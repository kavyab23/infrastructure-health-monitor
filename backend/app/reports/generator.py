"""Jinja2 HTML report generator and SMTP email delivery service."""

from __future__ import annotations

import smtplib
from datetime import date, datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from backend.app.core.config import Settings
from backend.app.core.logging import get_logger
from backend.app.database.repository import MonitoringRepository
from backend.app.models.entities import DailyReport

logger = get_logger(__name__)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


class ReportService:
    """Renders daily Jinja2 HTML reports and optionally emails recipients."""

    def __init__(self, settings: Settings, repo: MonitoringRepository) -> None:
        self.settings = settings
        self.repo = repo
        self.output_dir = Path(settings.report_output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.env = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def generate_daily_report(
        self,
        *,
        report_date: date | None = None,
        send_email: bool = False,
    ) -> DailyReport:
        target_date = report_date or datetime.now(timezone.utc).date()
        records = self.repo.get_health_records_for_date(target_date)
        anomalies = self.repo.list_anomalies(since_hours=self.settings.report_lookback_hours, limit=250)
        recommendations = self.repo.list_recommendations(limit=100)

        total = len(records)
        healthy = sum(1 for r in records if r.overall_status == "healthy")
        at_risk = sum(1 for r in records if r.overall_status == "at_risk")
        critical = sum(1 for r in records if r.overall_status == "critical")
        offline = sum(1 for r in records if r.overall_status == "offline")

        flagged_hosts = [r.hostname for r in records if r.overall_status in ("critical", "offline", "at_risk")]
        if flagged_hosts:
            exec_summary = (
                f"Monitored {total} servers: {healthy} healthy, {at_risk} at-risk, "
                f"{critical} critical, {offline} offline. Attention required on: {', '.join(flagged_hosts)}."
            )
        else:
            exec_summary = f"All {total} monitored servers are healthy with zero critical anomalies."

        template = self.env.get_template("daily_report.html")
        html_content = template.render(
            report_date=target_date.isoformat(),
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            total_servers=total,
            healthy_servers=healthy,
            at_risk_servers=at_risk,
            critical_servers=critical,
            offline_servers=offline,
            executive_summary=exec_summary,
            health_records=records,
            anomalies=anomalies,
            recommendations=recommendations,
        )

        html_path = self.output_dir / f"health_report_{target_date.isoformat()}.html"
        html_path.write_text(html_content, encoding="utf-8")

        email_sent = False
        recipients = self.settings.recipient_list
        if send_email and self.settings.email_enabled and recipients:
            email_sent = self._send_email(
                subject=f"[Infra Health] Daily Report {target_date.isoformat()} - Critical:{critical} Offline:{offline}",
                html_body=html_content,
                recipients=recipients,
            )

        report = self.repo.upsert_daily_report(
            {
                "report_date": target_date,
                "total_servers": total,
                "healthy_servers": healthy,
                "at_risk_servers": at_risk,
                "critical_servers": critical,
                "offline_servers": offline,
                "total_anomalies": len(anomalies),
                "executive_summary": exec_summary,
                "html_path": str(html_path),
                "email_sent": email_sent,
                "email_recipients": ",".join(recipients),
            }
        )
        self.repo.session.commit()
        logger.info(
            "daily_report_generated",
            report_date=target_date.isoformat(),
            html_path=str(html_path),
            email_sent=email_sent,
        )
        return report

    def _send_email(self, *, subject: str, html_body: str, recipients: list[str]) -> bool:
        msg = EmailMessage()
        msg["Subject"] = subject
        msg["From"] = self.settings.email_from
        msg["To"] = ", ".join(recipients)
        msg.set_content("Your email client does not support HTML. Please inspect the attached or stored HTML report.")
        msg.add_alternative(html_body, subtype="html")

        try:
            with smtplib.SMTP(self.settings.smtp_host, self.settings.smtp_port, timeout=15) as server:
                if self.settings.smtp_use_tls:
                    server.starttls()
                if self.settings.smtp_username and self.settings.smtp_password:
                    server.login(self.settings.smtp_username, self.settings.smtp_password)
                server.send_message(msg)
            return True
        except Exception as exc:
            logger.error("report_email_failed", error=str(exc), recipients=recipients)
            return False
