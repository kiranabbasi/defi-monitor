"""Run: python -m streamlit run dashboard.py -- demo.db"""
import sys
import streamlit as st
from exploitmon.ui import pages, theme, research
from exploitmon.ui.data import Repo
from exploitmon.ui import ml_page
from pathlib import Path
BASE = Path(__file__).resolve().parent
initial = Path(sys.argv[1]) if len(sys.argv) > 1 else (BASE / 'benchmark.db' if (BASE / 'benchmark.db').exists() else BASE / 'live_monitor.db')
initial = initial.resolve()
choices = list(dict.fromkeys([initial, *sorted(BASE.glob('*.db')), BASE / 'lab_output/lab.db']))

st.set_page_config(page_title='ExploitMon', page_icon=':material/shield:', layout='wide', initial_sidebar_state='collapsed')
st.html(theme.CSS)  # CSS-only HTML; Streamlit does not render a visible Markdown block.
SECTIONS = {'Overview': pages.overview, 'Incidents': pages.incidents_page,'Machine Learning': ml_page.render, 'Investigation': pages.investigation, 'Monitoring': pages.monitoring, 'Protocols': research.protocols, 'Evaluation': research.evaluation}
DB = str(st.selectbox('Data source', choices, format_func=lambda p: str(p.relative_to(BASE)) if p.is_relative_to(BASE) else str(p), key='database_source'))
shell_repo = Repo(DB)
try:
    pages.header(shell_repo, None, list(SECTIONS))
finally:
    shell_repo.close()
# One compact navigation row, with refresh controls in a native popover.
with st.container(key="workspace_bar"):
    nav_col, settings_col = st.columns([5, 1], vertical_alignment="center")
    with nav_col:
        choice = pages.nav(list(SECTIONS))
    with settings_col:
        with st.popover("Data & refresh", icon=":material/settings:", use_container_width=True):
            refresh = st.selectbox("Dashboard refresh", ["10 seconds", "30 seconds", "Manual"], key="refresh_interval")
            if st.button("Refresh now", icon=":material/refresh:", use_container_width=True):
                st.rerun()
def render():
    repo=Repo(DB)
    try:
        if not repo.ready:
            st.error(f'No readable monitor database: {DB}. {repo.error or "Start the monitor first."}')
            return
        mode=repo.meta('mode','unverified')
        if mode != 'live': st.warning(f'Data mode: {mode}. This is not a live security feed.')
        else: st.caption('Mined-block monitoring · reactive detection, not exploit prevention')
        st.caption(f'Database: {DB}')
        incidents=repo.incidents()
        if not repo.counts()['blocks'] and not repo.counts()['samples']:
            st.warning('No processed data yet. Start the QuickNode monitor against this database.')
        if len(incidents)==2000: st.warning('Showing latest 2,000 stored signals; incident summaries are limited to this sample.')
        SECTIONS[choice](repo, incidents)
        if repo.errors: st.warning('Database query issues: ' + '; '.join(dict.fromkeys(repo.errors)))
    finally: repo.close()
if refresh == 'Manual' or not hasattr(st,'fragment') or choice in ('Investigation','Incidents','Evaluation','Protocols'):
    if refresh != 'Manual' and choice in ('Investigation','Incidents','Evaluation','Protocols'): st.caption('Automatic refresh paused on this workspace.')
    render()
else: st.fragment(run_every=int(refresh.split()[0]))(render)()
