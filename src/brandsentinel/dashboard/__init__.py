"""Read-only analyst dashboard (PV5-0): a snapshot boundary, the Queue and the case page.

The dashboard never opens the live store. It reads a published, single-file snapshot
that an exporter wrote under its own account (`snapshot.py` has the contract), through
the engine's own read functions (`triage.list_cases`, `triage.load_case`), and renders
server-side with Jinja2 autoescaping and a strict CSP. It has no listener and sends
nothing: PV5-0 writes static pages for development preview only (`preview.py`).
"""
