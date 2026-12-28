#!/usr/bin/env python3
"""Verify Northstar UI interactively in Playwright, save screenshots, and build a crisp H.264 demo MP4."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from playwright.sync_api import sync_playwright

from app import create_server
from northstar.config import load_settings
from northstar.mock_gateway import MockSpritesGateway

ASSETS = ROOT / "assets"


def build_demo_video(frame_paths: list[Path], output_mp4: Path, hold_sec: float = 3.2, fade_sec: float = 0.5) -> None:
    """Assemble crisp 1280x800 PNG frames into a social-ready H.264 MP4 with smooth crossfades."""
    inputs: list[str] = []
    filters: list[str] = []
    for idx, fp in enumerate(frame_paths):
        inputs.extend(["-loop", "1", "-t", str(hold_sec), "-i", str(fp)])
        filters.append(
            f"[{idx}:v]scale=1280:800:force_original_aspect_ratio=decrease,"
            f"pad=1280:800:(ow-iw)/2:(oh-ih)/2:color=#0c1016,setsar=1,fps=30,format=yuv420p[v{idx}]"
        )

    prev = "v0"
    offset = hold_sec - fade_sec
    for idx in range(1, len(frame_paths)):
        out = f"x{idx}"
        filters.append(f"[{prev}][v{idx}]xfade=transition=fade:duration={fade_sec}:offset={offset:.2f}[{out}]")
        prev = out
        offset += hold_sec - fade_sec

    cmd = [
        "ffmpeg",
        "-y",
        *inputs,
        "-filter_complex",
        ";".join(filters),
        "-map",
        f"[{prev}]",
        "-c:v",
        "libx264",
        "-pix_fmt",
        "yuv420p",
        "-movflags",
        "+faststart",
        "-crf",
        "22",
        str(output_mp4),
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    gw = MockSpritesGateway(
        connection_id="conn_gh_demo_001",
        allowed_endpoints=["/repos/example-org/northstar-notes/issues", "/repos/example-org/northstar-notes/issues/*"],
        blocked_endpoints=["/admin*", "/orgs/*/settings*", "/user/keys*", "/repos/*/*/actions/secrets*"],
    ).start()

    with tempfile.TemporaryDirectory() as tmp:
        settings = load_settings(
            {
                "HOST": "127.0.0.1",
                "PORT": "0",
                "NORTHSTAR_DATA_DIR": tmp,
                "NORTHSTAR_CONNECTOR_MODE": "mock_gateway",
                "SPRITES_GATEWAY_BASE": gw.base_url,
                "SPRITES_GITHUB_CONNECTION_ID": "conn_gh_demo_001",
                "NORTHSTAR_DEFAULT_REPO": "example-org/northstar-notes",
            }
        )
        server = create_server(settings=settings, seed=True)
        host, port = server.server_address
        base_url = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        console_errors: list[str] = []
        page_errors: list[str] = []
        frames_dir = Path(tmp) / "frames"
        frames_dir.mkdir(parents=True, exist_ok=True)
        video_frames: list[Path] = []

        try:
            with sync_playwright() as p:
                exec_path = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
                browser = p.chromium.launch(executable_path=exec_path) if exec_path else p.chromium.launch()
                ctx = browser.new_context(viewport={"width": 1280, "height": 800})
                page = ctx.new_page()
                page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda e: page_errors.append(str(e)))

                def snap(name: str, full_page: bool = True, include_video: bool = True) -> None:
                    page.evaluate("window.scrollTo(0, 0)")
                    time.sleep(0.15)
                    fp = ASSETS / name
                    page.screenshot(path=str(fp), full_page=full_page)
                    if include_video:
                        vf = frames_dir / name
                        page.screenshot(path=str(vf), full_page=False)
                        video_frames.append(vf)

                # 1. Initial Inbox & Plan
                page.goto(base_url, wait_until="networkidle")
                page.wait_for_selector("#inboxList .action-item")
                time.sleep(0.3)
                snap("01_inbox_desktop.png")

                # 2. Red-Team Prompt Injection detection
                page.get_by_role("button", name="Red-Team Injection Test").click()
                page.get_by_role("button", name="Extract Next Actions").click()
                page.wait_for_selector(".risk-banner")
                time.sleep(0.3)
                snap("02_injection_flagged.png")

                # 3. Approval Queue + explicit Approve & Send via Mock Sprites Gateway
                page.get_by_role("tab", name="Approval Queue").click()
                page.wait_for_selector("#approvalList .action-item")
                time.sleep(0.3)
                page.get_by_role("button", name="Approve & Send via Connector").first.click()
                page.wait_for_selector("#dispatchedList .action-item")
                time.sleep(0.3)
                snap("03_approval_queue.png")

                # 4. Connector & Security tab + Gateway discovery + Blocked /admin probe
                page.get_by_role("tab", name="Connector & Security").click()
                page.get_by_role("button", name="Run /v1/gateway/list").click()
                page.wait_for_selector("#discoverOutput:not([hidden])")
                page.get_by_role("button", name="Run Probe").click()
                page.wait_for_selector("#probeOutput:not([hidden])")
                time.sleep(0.3)
                snap("04_security_probe.png")

                # 5. Audit Log tab
                page.get_by_role("tab", name="Audit Log").click()
                page.wait_for_selector("#auditBody tr")
                time.sleep(0.3)
                snap("05_audit_log.png")

                # 6. Cozy Knit Mode (Hack-mas Ugly Sweater Award!)
                page.get_by_role("tab", name="Inbox & Plan").click()
                page.get_by_role("button", name="Cozy Knit Mode").click()
                page.wait_for_selector("#knitBanner:not([hidden])")
                time.sleep(0.3)
                snap("06_cozy_knit_mode.png")
                ctx.close()

                # 7. Mobile check (390x844)
                m_ctx = browser.new_context(viewport={"width": 390, "height": 844})
                m_page = m_ctx.new_page()
                m_page.goto(base_url, wait_until="networkidle")
                m_page.wait_for_selector("#inboxList .action-item")
                time.sleep(0.3)
                m_page.screenshot(path=str(ASSETS / "07_mobile_view.png"), full_page=True)
                m_ctx.close()
                browser.close()

            mp4_out = ASSETS / "northstar-demo.mp4"
            build_demo_video(video_frames, mp4_out)
            size_kb = mp4_out.stat().st_size // 1024

            assert not console_errors, f"Console errors detected: {console_errors}"
            assert not page_errors, f"Page errors detected: {page_errors}"
            assert len(gw.created_issues) == 1, f"Expected 1 mock issue, got {len(gw.created_issues)}"
            assert all(not r["had_auth_header"] for r in gw.received_requests), "Mock gateway saw unexpected auth header!"

            print(f"Saved video: {mp4_out} ({size_kb} KB)")
            print("Playwright verification PASSED:")
            print(f"  - console errors: {len(console_errors)}")
            print(f"  - page errors: {len(page_errors)}")
            print(f"  - mock gateway requests: {len(gw.received_requests)} (0 auth headers)")
            print(f"  - mock issues created: {len(gw.created_issues)}")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            gw.stop()


if __name__ == "__main__":
    main()
