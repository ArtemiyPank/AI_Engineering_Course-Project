"""Streamlit dashboard for Vulnerability Analyzer.

Run (via docker-compose):
    streamlit run services/dashboard/app.py
"""
from __future__ import annotations

import os

import httpx
import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="Vulnerability Analyzer",
    page_icon=None,
    layout="wide",
)

API_BASE = os.getenv("API_GATEWAY_URL", "http://api_gateway:8000")


def api_get(path: str, params: dict | None = None) -> tuple[int, dict | list | None, str | None]:
    """GET request to the API gateway. Returns (status, json | None, error_message | None)."""
    try:
        resp = httpx.get(f"{API_BASE}{path}", params=params, timeout=5.0)
        if resp.status_code == 200:
            return resp.status_code, resp.json(), None
        return resp.status_code, None, resp.text
    except httpx.HTTPError as exc:
        return 0, None, str(exc)


def api_post(
    path: str,
    params: dict | None = None,
    json: dict | None = None,
) -> tuple[int, dict | None, str | None]:
    try:
        resp = httpx.post(
            f"{API_BASE}{path}", params=params, json=json, timeout=5.0
        )
        if resp.status_code in (200, 201):
            return resp.status_code, resp.json(), None
        return resp.status_code, None, resp.text
    except httpx.HTTPError as exc:
        return 0, None, str(exc)


def api_delete(path: str) -> tuple[int, str | None]:
    try:
        resp = httpx.delete(f"{API_BASE}{path}", timeout=5.0)
        if resp.status_code in (200, 204):
            return resp.status_code, None
        return resp.status_code, resp.text
    except httpx.HTTPError as exc:
        return 0, str(exc)


st.title("Vulnerability Analyzer Platform")
st.caption("AI Engineering course project")

with st.sidebar:
    st.header("Navigation")
    page = st.radio(
        "Page",
        ("Overview", "Vulnerabilities", "Projects", "Exposure findings"),
        index=0,
    )
    st.divider()
    st.caption(f"API: `{API_BASE}`")

# ─── Overview ─────────────────────────────────────────────────────────
if page == "Overview":
    st.subheader("Platform status")
    status, body, err = api_get("/healthz")
    if status == 200:
        st.success(f"API Gateway: {body}")
    elif err:
        st.error(f"API Gateway unavailable: {err}")
    else:
        st.warning(f"API Gateway returned {status}")

    st.subheader("Sync controls")
    col1, col2 = st.columns([1, 3])
    with col1:
        ecosystem = st.selectbox(
            "Ecosystem",
            ["PyPI", "npm", "Maven", "Go", "RubyGems", "NuGet", "crates.io"],
            index=0,
        )
    with col2:
        if st.button("Run OSV sync"):
            s, b, e = api_post("/v1/sync/osv", params={"ecosystem": ecosystem})
            if s == 200:
                st.success(f"Job queued: {b}")
            else:
                st.error(f"Failed to enqueue: {e or s}")

# ─── Vulnerabilities ──────────────────────────────────────────────────
elif page == "Vulnerabilities":
    st.subheader("Vulnerabilities")
    cols = st.columns([2, 1, 1, 1])
    with cols[0]:
        search = st.text_input("Search (by id or summary)", "")
    with cols[1]:
        limit = st.slider("Limit", 10, 200, 50, step=10)
    with cols[2]:
        order_by = st.selectbox("Sort by", ["priority", "modified_at"], index=0)
    with cols[3]:
        provider = st.selectbox("Provider", ["rule", "ai"], index=0)

    params: dict = {
        "limit": limit,
        "offset": 0,
        "order_by": order_by,
        "provider": provider,
    }
    if search:
        params["search"] = search

    status, body, err = api_get("/v1/vulnerabilities", params=params)
    if status != 200:
        st.error(f"Failed to fetch data: {err or status}")
    elif body is None:
        st.warning("Empty response")
    else:
        total = body.get("total", 0)
        items = body.get("items", [])
        st.caption(
            f"Total: {total} · order_by={body.get('order_by', '?')} · provider={body.get('provider', '?')}"
        )
        if items:
            # Move priority_score to the first column so it's visible.
            df = pd.DataFrame(items)
            preferred = [
                "priority_score",
                "id",
                "summary",
                "severity_raw",
                "modified_at",
                "published_at",
            ]
            ordered_cols = [c for c in preferred if c in df.columns] + [
                c for c in df.columns if c not in preferred
            ]
            df = df[ordered_cols]
            st.dataframe(df, use_container_width=True, hide_index=True)

            selected_id = st.selectbox(
                "Details by ID",
                [""] + [it["id"] for it in items],
                index=0,
            )
            if selected_id:
                ds, detail, derr = api_get(f"/v1/vulnerabilities/{selected_id}")
                if ds == 200 and detail:
                    if detail.get("priority_scores"):
                        st.markdown("**Priority scores**")
                        st.dataframe(
                            pd.DataFrame(detail["priority_scores"]),
                            use_container_width=True,
                            hide_index=True,
                        )
                    score_col, _ = st.columns([1, 3])
                    with score_col:
                        if st.button("Recompute priority"):
                            sp_status, sp_body, sp_err = api_post(
                                f"/v1/score/{selected_id}",
                                params={"provider": provider},
                            )
                            if sp_status == 200:
                                st.success(f"Score job queued: {sp_body}")
                            else:
                                st.error(
                                    f"Failed to enqueue: {sp_err or sp_status}"
                                )
                    st.json(detail)
                else:
                    st.error(f"Failed to fetch details: {derr or ds}")
        else:
            st.info("No vulnerabilities collected yet. Run OSV sync on the 'Overview' page.")

# ─── Projects ─────────────────────────────────────────────────────────
elif page == "Projects":
    st.subheader("Register a project")
    with st.form("register_project"):
        cols = st.columns([2, 1, 3])
        with cols[0]:
            new_name = st.text_input("Project name", "")
        with cols[1]:
            new_source_type = st.radio(
                "Source type", ("local", "git"), index=1
            )
        with cols[2]:
            new_location = st.text_input(
                "Location (URL for git / path for local)", ""
            )
        submitted = st.form_submit_button("Register")
        if submitted:
            if not new_name or not new_location:
                st.warning("Please fill in the name and location.")
            else:
                s, b, e = api_post(
                    "/v1/projects",
                    json={
                        "name": new_name,
                        "source_type": new_source_type,
                        "location": new_location,
                    },
                )
                if s in (200, 201) and b is not None:
                    st.success(f"Project registered: id={b.get('id')}")
                else:
                    st.error(f"Failed to register: {e or s}")

    st.divider()
    st.subheader("Registered projects")
    status, body, err = api_get("/v1/projects", params={"limit": 200, "offset": 0})
    if status != 200:
        st.error(f"Failed to fetch the list: {err or status}")
    elif not body or not body.get("items"):
        st.info("No projects registered yet.")
    else:
        # Hint banner for users whose first scan turned up nothing.
        if any(p.get("scan_status") == "no_manifests" for p in body["items"]):
            st.warning(
                "Some projects have **no recognized lock files** "
                "(`package-lock.json`, `requirements.txt`, `Cargo.lock`, "
                "`packages.lock.json` for .NET, etc.). Trivy can only scan "
                "**resolved** dependency graphs, so projects with only "
                "manifests (e.g. `package.json` without a lockfile, "
                "`.csproj` without `packages.lock.json`) will show "
                "0 findings. Add a lockfile to the repo and rescan."
            )

        STATUS_BADGE = {
            "not_scanned": "not scanned",
            "no_manifests": "no lock files detected",
            "clean": "no vulnerabilities",
            "vulnerable": "vulnerable",
        }

        for proj in body["items"]:
            pid = proj["id"]
            with st.container(border=True):
                cols = st.columns([3, 1, 1, 1, 1])
                with cols[0]:
                    st.markdown(
                        f"**{proj['name']}** · `{proj['source_type']}` · "
                        f"{STATUS_BADGE.get(proj.get('scan_status', 'not_scanned'))}  \n"
                        f"_{proj.get('location') or ''}_"
                    )
                    st.caption(
                        f"workspace: `{proj.get('workspace_path') or '—'}` · "
                        f"last_scanned: {proj.get('last_scanned_at') or '—'}"
                    )
                with cols[1]:
                    st.metric("Deps", proj.get("dependency_count", 0))
                with cols[2]:
                    st.metric("Findings", proj.get("finding_count", 0))
                with cols[3]:
                    if st.button("Scan", key=f"scan-{pid}"):
                        s2, b2, e2 = api_post(f"/v1/projects/{pid}/scan")
                        if s2 in (200, 201) and b2 is not None:
                            st.success(f"Queued: {b2.get('job_id')}")
                        else:
                            st.error(f"Failed: {e2 or s2}")
                with cols[4]:
                    if st.button("Delete", key=f"del-{pid}"):
                        ds, derr = api_delete(f"/v1/projects/{pid}")
                        if ds in (200, 204):
                            st.success("Deleted, please refresh the page.")
                        else:
                            st.error(f"Failed: {derr or ds}")

# ─── Exposure findings ────────────────────────────────────────────────
elif page == "Exposure findings":
    st.subheader("Exposure findings")

    pstatus, pbody, perr = api_get("/v1/projects", params={"limit": 200, "offset": 0})
    if pstatus != 200 or pbody is None:
        st.error(f"Failed to fetch the project list: {perr or pstatus}")
    elif not pbody.get("items"):
        st.info("No projects registered yet.")
    else:
        projects = pbody["items"]
        options = {f"{p['name']} (#{p['id']})": p["id"] for p in projects}
        selected_label = st.selectbox("Project", list(options.keys()), index=0)
        selected_pid = options[selected_label]

        fcols = st.columns([1, 3])
        with fcols[0]:
            f_limit = st.slider("Limit", 10, 500, 100, step=10)

        fs, fb, ferr = api_get(
            f"/v1/projects/{selected_pid}/findings",
            params={"limit": f_limit, "offset": 0},
        )
        if fs != 200 or fb is None:
            st.error(f"Failed to fetch findings: {ferr or fs}")
        else:
            total = fb.get("total", 0)
            items = fb.get("items", [])
            st.caption(f"Total findings: {total}")
            if items:
                df = pd.DataFrame(items)
                preferred = [
                    "vuln_id",
                    "package",
                    "version",
                    "vuln_severity",
                    "vuln_summary",
                    "status",
                    "detected_at",
                ]
                ordered_cols = [c for c in preferred if c in df.columns] + [
                    c for c in df.columns if c not in preferred
                ]
                df = df[ordered_cols]
                st.dataframe(df, use_container_width=True, hide_index=True)
            else:
                st.info("No findings yet. Run a scan from the 'Projects' page.")
