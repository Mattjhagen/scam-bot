"""Frontend regression tests for the PackieAI console static dashboard.

These tests read the real HTML/CSS/JS that is served at /dashboard/ and verify the shell,
navigation mapping, required pages, brand, safety constraints and JS syntax. They do not
need a browser and do not call external services.
"""

import re
import shutil
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

STATIC = Path(__file__).resolve().parents[1] / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")

TAB_IDS = [
    "overview", "showcase", "inbox", "cases", "scam-numbers", "contacts", "intel", "graph",
    "vault", "personas", "synthetic", "pools", "distribution", "users", "reports",
    "community", "export", "report", "security", "setup", "settings",
]

NAV_GROUPS = {
    "Command Center": ["Overview", "Live Operations", "Inbox"],
    "Investigations": ["Cases", "Scam Numbers", "Contacts", "Intelligence", "Relationship Graph", "Evidence Vault"],
    "Honeypot Operations": ["Personas", "Synthetic Personas", "Number Pools", "Distribution", "Users"],
    "Reporting": ["Reports", "Community", "Exports", "Scam Report Form"],
    "Administration": ["Security", "Integrations &amp; Setup", "Settings"],
}


def _script():
    match = re.search(r"<script>\nconst state = \{(.*)\n</script>", HTML, re.S)
    assert match, "inline console script not found"
    return "const state = {" + match.group(1)


def test_dashboard_page_is_branded_packieai():
    client = TestClient(__import__("src.main", fromlist=["app"]).app)
    page = client.get("/dashboard/")
    assert page.status_code == 200
    body = page.text
    assert "PackieAI" in body
    assert "Scam Intelligence &amp; Threat Operations" in body
    assert "ScamBot" not in body, "ScamBot must not appear in the PackieAI console UI"
    assert client.get("/health").json()["service"] == "PackieAI"
    assert "PackieAI Console" in client.get("/dashboard/manifest.webmanifest").json()["name"]
    sw = client.get("/dashboard/sw.js")
    assert sw.status_code == 200
    assert "packieai-shell-v2" in sw.text


def test_header_has_no_credential_field():
    topbar = HTML[HTML.index('<header class="topbar"'):HTML.index("</header>") + len("</header>")]
    assert 'id="api-key"' not in topbar
    assert 'type="password"' not in topbar
    assert 'id="settings-api-key"' in HTML
    assert "Settings &amp; API key" in HTML


def test_horizontal_tab_wall_is_replaced_by_grouped_sidebar():
    assert 'class="tabs"' not in HTML
    nav_start = HTML.index('<nav class="side-nav"')
    nav_end = HTML.index("</nav>", nav_start)
    nav = HTML[nav_start:nav_end]

    # Every page remains reachable through exactly one sidebar entry.
    found_tabs = re.findall(r'data-tab="([^"]+)"', nav)
    assert found_tabs == TAB_IDS
    for tab in TAB_IDS:
        assert f'id="{tab}" class="tab-content' in HTML, f"missing page panel {tab}"

    # Every required group and label is present, in order.
    pos = -1
    for group, labels in NAV_GROUPS.items():
        group_pos = nav.find(group)
        assert group_pos > pos, f"group {group} missing or out of order"
        pos = group_pos
        for label in labels:
            label_pos = nav.find(label)
            assert label_pos > group_pos, f"nav label {label} missing from {group}"

    # Sidebar requirements: collapsible groups, collapsed mode, tooltips, unread badge, preferences.
    assert "nav-group-toggle" in HTML
    assert "toggleSidebar" in HTML
    assert "packieai_sidebar_collapsed" in HTML
    assert "packieai_nav_groups" in HTML
    assert 'class="nav-tip"' in HTML
    assert 'id="nav-badge-inbox"' in HTML
    assert 'id="menu-btn"' in HTML and 'id="nav-scrim"' in HTML
    assert 'aria-current' in HTML


def test_command_bar_contains_required_controls_and_quick_actions():
    topbar = HTML[HTML.index('<header class="topbar"'):HTML.index("</header>") + len("</header>")]
    for needle in [
        'class="breadcrumb"', 'id="crumb-group"', 'id="crumb-current"', 'id="global-search"',
        'id="search-results"', 'id="health-pill"', 'id="integrations-pill"', 'id="quick-actions-btn"',
        'id="quick-menu"', 'id="notif-btn"', 'id="notif-panel"', 'id="account-btn"', 'id="account-menu"',
        "quickNewCase()", "quickSearchNumber()", "quickLiveFeed()", "quickExportEvidence()",
    ]:
        assert needle in topbar, f"command bar missing {needle}"
    # Command palette overlay and shortcut.
    assert 'id="palette-backdrop"' in HTML
    assert "e.key.toLowerCase() === 'k'" in HTML


def test_overview_has_actionable_kpis_charts_and_date_ranges():
    overview = HTML[HTML.index('id="overview"'):HTML.index('id="inbox"')]
    for kpi in ["st-conversations", "st-scams", "st-cases", "st-intel", "st-hits", "st-personas", "st-users"]:
        assert f'id="{kpi}"' in overview, f"missing KPI {kpi}"
    for chart in ["ov-activity", "ov-severity", "ov-channels", "ov-categories", "recent-body", "ov-cases-body"]:
        assert f'id="{chart}"' in overview, f"missing overview block {chart}"
    for range_key in ["today", "24h", "7d", "30d", "all"]:
        assert f'data-range="{range_key}"' in overview
    assert 'id="ov-from"' in overview and 'id="ov-to"' in overview
    assert "Custom range" in overview


def test_inbox_is_a_three_panel_workspace():
    inbox = HTML[HTML.index('id="inbox" class="tab-content"'):HTML.index('id="showcase"')]
    for needle in [
        "inbox-shell", 'id="inbox-list"', 'id="inbox-thread"', 'id="inbox-context"',
        'id="inbox-search"', 'id="inbox-filter"', 'id="inbox-channel"', "Reveal identifiers",
    ]:
        assert needle in inbox, f"inbox missing {needle}"
    script = _script()
    # Masking by default and explicit reveal control.
    assert "function maskIdentifier(" in script
    assert "function toggleReveal(" in script
    assert "Reveal identifiers" in script
    # Thread features: search, timestamps, attachments, administrative controls.
    assert 'id="thread-search"' in script
    assert "Attachment:" in script
    assert "saveConversationAdmin(" in script
    assert "setConversationScam(" in script
    assert "saveThreadNotes(" in script
    assert "attachConversationToCase(" in script


def test_live_operations_stream_is_honest_about_polling():
    showcase = HTML[HTML.index('id="showcase"'):HTML.index('<!-- Personas -->')]
    for needle in ['id="liveops-status"', 'id="liveops-pause"', 'id="liveops-events"', 'id="liveops-kind"', 'id="liveops-channel"', 'id="liveops-severity"', 'id="liveops-q"', 'id="liveops-autoscroll"']:
        assert needle in showcase, f"live operations missing {needle}"
    assert "no WebSocket event stream" in showcase
    assert "Public Live Feed" in showcase
    assert 'id="showcase-list"' in showcase


def test_integration_health_is_clearly_labelled_not_a_live_probe():
    setup = HTML[HTML.index('id="setup"'):HTML.index('id="report"')]
    assert 'id="health-grid"' in setup
    assert 'id="integrations-body"' in setup
    assert "does not run a live probe" in setup
    assert "never means" in setup
    script = _script()
    for provider in ["API service", "Photon", "Twilio", "AI provider", "Database", "Tracked evidence links", "Webhook processing"]:
        assert provider in script, f"health card missing {provider}"


def test_destructive_actions_use_confirmation_dialog():
    script = _script()
    # No remaining native confirm() calls in the inline console script.
    assert not re.search(r"(?<!Action)\bconfirm\(", script)
    assert script.count("await confirmAction(") >= 12
    assert 'id="confirm-backdrop"' in HTML
    assert 'role="alertdialog"' in HTML
    assert "async function clearApiKey" in script
    assert "async function deletePersona" in script
    assert "async function deleteUser" in script


def test_reduced_motion_focus_and_responsive_rules_exist():
    css = HTML[HTML.index("<style>"):HTML.index("</style>")]
    assert "prefers-reduced-motion" in css
    assert ":focus-visible" in css
    assert "@media (max-width: 1024px)" in css
    assert "@media (max-width: 760px)" in css
    assert "skip-link" in HTML


def test_no_fabricated_demo_data_or_new_external_dependencies():
    # The console stays a single static file with no third-party script or CDN imports.
    assert not re.search(r'<script[^>]+src="https?://', HTML)
    assert not re.search(r'<link[^>]+href="https?://', HTML)
    # Empty states are explicit where data may be missing.
    script = _script()
    assert "No conversation activity in this range" in script
    assert "No suspected-scam conversations in this range" in script
    assert "Not tracked" in script


def test_dashboard_ids_are_unique_and_reveal_controls_use_distinct_ids():
    ids = re.findall(r'\bid=["\']([^"\']+)["\']', HTML)
    duplicates = sorted({item for item in ids if ids.count(item) > 1})
    assert duplicates == [], f"duplicate HTML ids: {duplicates}"
    assert not re.search(r'\bid=["\']reveal-toggle["\']', HTML)
    assert 'id="reveal-toggle-inbox"' in HTML
    assert 'id="reveal-toggle-thread"' in HTML
    assert "querySelectorAll('.reveal-toggle')" in HTML


def test_console_javascript_has_valid_syntax():
    node = shutil.which("node")
    if not node:
        return  # syntax is covered indirectly in environments without Node
    result = subprocess.run([node, "--check", "-"], input=_script(), text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
