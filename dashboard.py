"""ExploitMon dashboard: python -m streamlit run dashboard.py -- showcase.db"""
import sys
from pathlib import Path
import streamlit as st
from exploitmon.ui import pages, theme, research, ml_page
from exploitmon.ui.data import Repo

BASE = Path(__file__).resolve().parent
st.set_page_config(page_title="ExploitMon", page_icon=":material/shield:",
                   layout="wide", initial_sidebar_state="collapsed")
st.html(theme.CSS)

SECTIONS = {
    "Overview": pages.overview, "Incidents": pages.incidents_page,
    "Investigation": pages.investigation, "Monitoring": pages.monitoring,
    "Protocols": research.protocols, "Evaluation": research.evaluation,
    "Machine Learning": ml_page.render,
}
DATASETS = {
    "showcase.db": "Ethereum overview · historical + live records",
    "benchmark.db": "Historical exploit benchmark",
    "live_monitor.db": "Ethereum monitoring records",
    "security_validation.db": "Controlled security validation",
    "lab_output/lab.db": "Controlled laboratory benchmark",
}
paths = [BASE / name for name in DATASETS if (BASE / name).is_file()]
if len(sys.argv) > 1:
    initial = Path(sys.argv[1]).resolve()
    if initial.is_file() and initial not in paths:
        paths.insert(0, initial)
else:
    initial = paths[0] if paths else BASE / "showcase.db"
# Keep explicitly supplied and existing recognised datasets, not stray files.
def dataset_name(path):
    relative = path.relative_to(BASE).as_posix() if path.is_relative_to(BASE) else path.name
    return DATASETS.get(relative, path.name)

options = {dataset_name(path): path for path in paths}
default = dataset_name(initial) if initial in paths else next(iter(options), None)
key = "exploitmon_dataset_v2"
requested = st.query_params.get("dataset")
if requested in options and st.session_state.get(key) != requested:
    st.session_state[key] = requested
if st.session_state.get(key) not in options:
    st.session_state[key] = default

def change_dataset():
    st.query_params["dataset"] = st.session_state[key]
    st.query_params.pop("inc", None)

with st.container(key="workspace_bar"):
    nav_col, settings_col = st.columns([5, 1], vertical_alignment="center")
    with nav_col:
        choice = pages.nav(list(SECTIONS))
    with settings_col:
        with st.popover("Workspace settings", icon=":material/settings:", use_container_width=True):
            if options:
                selected = st.selectbox("Dataset", list(options), key=key, on_change=change_dataset)
            else:
                selected = None
                st.caption("No supported database found.")
            refresh = st.selectbox("Refresh interval", ["10 seconds", "30 seconds", "Manual"],
                                   key="refresh_interval")
            if st.button("Refresh now", use_container_width=True):
                st.rerun()
DB = str(options[selected]) if selected else str(initial)

shell_repo = Repo(DB)
try:
    pages.header(shell_repo, choice, list(SECTIONS))
finally:
    shell_repo.close()

def render():
    # Model evaluation is independent of the selected SQLite dataset.
    if choice == "Machine Learning":
        return ml_page.render()
    repo = Repo(DB)
    try:
        if not repo.ready:
            st.error("No readable dataset is available. Select an existing dataset in Workspace settings.")
            return
        mode = repo.meta("mode", "unverified")
        descriptions = {
            "live": "Recorded mined-block observations. Freshness depends on the external monitor.",
            "historical_benchmark": "Historical replay / stored Ethereum records. Not a live feed.",
            "controlled_testing": "Simulated security scenarios. Not observed Ethereum transactions.",
            "demo": "Simulated demonstration records.",
        }
        if mode in descriptions:
            st.caption(descriptions[mode])
        else:
            st.caption("Stored dataset · provenance has not been verified.")
        incidents = repo.incidents()
        counts = repo.counts()
        if not counts["blocks"] and not counts["samples"]:
            st.info("No processed transactions are recorded in this dataset.")
        if len(incidents) == 2000:
            st.warning("Showing the latest 2,000 stored signals; incident summaries are limited to this sample.")
        SECTIONS[choice](repo, incidents)
        if repo.errors:
            st.warning("Some database information could not be retrieved.")
    finally:
        repo.close()

interactive = ("Investigation", "Incidents", "Evaluation", "Protocols", "Machine Learning")
if refresh == "Manual" or not hasattr(st, "fragment") or choice in interactive:
    render()
else:
    st.fragment(run_every=int(refresh.split()[0]))(render)()
