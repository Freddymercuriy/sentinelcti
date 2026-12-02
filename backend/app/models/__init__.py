"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from app.models.alerting import Alert, AlertRule, Notification, NotificationChannel, Report, ReportDefinition
from app.models.base import Base, utcnow
from app.models.ddl import register_ddl_events
from app.models.exposure import Breach, Exposure
from app.models.foundation import (
    Asset,
    AssetSoftware,
    AuditChainHead,
    AuditLog,
    EventOutbox,
    Integration,
    ProcessingRecord,
    RetentionPolicy,
    User,
)
from app.models.intel import (
    AllowlistEntry,
    AttackTechnique,
    FeedRun,
    FeedSource,
    Ioc,
    IocSighting,
    Vulnerability,
    VulnerabilityMatch,
)
from app.models.regional import (
    IpCountryRange,
    LlmCache,
    LlmUsageDaily,
    RegionalDictionaryTerm,
    RegionalIncident,
    RegionalItem,
    RegionalItemTombstone,
    RegionalMedia,
    RegionalPublication,
    RegionalSettings,
    RegionalSourceCandidate,
    RegionalSourceProfile,
)

register_ddl_events()

__all__ = [
    "Alert",
    "AlertRule",
    "AllowlistEntry",
    "Asset",
    "AssetSoftware",
    "AttackTechnique",
    "AuditChainHead",
    "AuditLog",
    "Base",
    "Breach",
    "EventOutbox",
    "Exposure",
    "FeedRun",
    "FeedSource",
    "Integration",
    "Ioc",
    "IocSighting",
    "IpCountryRange",
    "LlmCache",
    "LlmUsageDaily",
    "Notification",
    "NotificationChannel",
    "ProcessingRecord",
    "RegionalDictionaryTerm",
    "RegionalIncident",
    "RegionalItem",
    "RegionalItemTombstone",
    "RegionalMedia",
    "RegionalPublication",
    "RegionalSettings",
    "RegionalSourceCandidate",
    "RegionalSourceProfile",
    "Report",
    "ReportDefinition",
    "RetentionPolicy",
    "User",
    "Vulnerability",
    "VulnerabilityMatch",
    "utcnow",
]
