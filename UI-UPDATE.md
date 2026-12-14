# Palette and interface update

This version builds on the previously upgraded project; detection and storage logic are unchanged.

- Sea Pink `#E098AC`: high-severity signals and brand accents.
- Beet Red `#68002C`: primary navigation, critical alerts, links and charts.
- Crystal Blue `#A6C9DD`: informational accents, low severity and protocol graph nodes.
- Lemon Icing `#FFF8D5`: application canvas and light text on burgundy.
- Rum Raisin `#441910`: primary text.
- Supporting neutral shades and green health indicators preserve semantic distinction and readable contrast.

Changes: light Streamlit configuration, editorial headings, branded header, flexible KPI cards, scrollable tables, keyboard focus, mobile column stacking, full-width incident search, collapsible refresh settings, matching investigation gauge and graph colors. Existing data-mode warnings and refresh protection remain intact.

Run from the project directory after installing requirements: `python -m streamlit run dashboard.py -- monitor.db`. For demonstration data use `python -m exploitmon --db demo.db demo` and pass `demo.db` instead.

Verification: Python compilation passed. Streamlit is unavailable in the editing environment, so interactive browser tests and overlap checks are pending. Suggested viewports: 320, 375, 768, 1024, 1440 pixels. Check all four pages, long addresses, filters, graph, tables, navigation and refresh settings. The historical standalone report.html and PDF are not restyled.
