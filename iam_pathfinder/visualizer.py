from __future__ import annotations

import json
from pathlib import Path

from iam_pathfinder.graph import ADMIN_SINK_ARN, AttackPath, IAMAttackGraph
from iam_pathfinder.remediate import RemediationPatch


def export_html_report(
    graph: IAMAttackGraph,
    paths: list[AttackPath],
    patches: list[RemediationPatch],
    output_path: str | Path = "attack_graph.html",
) -> Path:
    """
    Generate a self-contained, interactive HTML/SVG Attack Graph & Remediation Dashboard.
    Requires zero external CDN dependencies so it opens offline in any browser.
    """
    # Collect all principals plus the virtual AdministratorAccess sink node
    nodes: list[dict[str, str | bool]] = []
    for arn, principal in graph.env.principals.items():
        nodes.append(
            {
                "id": arn,
                "label": principal.name,
                "kind": principal.kind,
                "is_admin": principal.is_admin,
            }
        )
    nodes.append(
        {
            "id": ADMIN_SINK_ARN,
            "label": "AdministratorAccess (*)",
            "kind": "sink",
            "is_admin": True,
        }
    )

    # Flatten all directed escalation edges for client-side SVG rendering
    links: list[dict[str, str | list[str]]] = []
    for edge_list in graph.edges.values():
        for e in edge_list:
            links.append(
                {
                    "source": e.source_arn,
                    "target": e.target_arn,
                    "technique": e.technique,
                    "mitre_id": e.mitre_id,
                    "severity": e.severity,
                    "description": e.description,
                }
            )

    # Serialize attack paths and remediation patches for the interactive side panel
    serialized_paths = [
        {
            "start_name": p.start_name,
            "start_arn": p.start_arn,
            "severity": p.severity,
            "hop_count": p.hop_count,
            "hops": [
                {
                    "source": h.source_arn.split("/")[-1],
                    "target": h.target_arn.split("/")[-1],
                    "technique": h.technique,
                    "mitre_id": h.mitre_id,
                    "description": h.description,
                }
                for h in p.hops
            ],
        }
        for p in paths
    ]

    serialized_patches = [
        {
            "principal_arn": patch.principal_arn,
            "technique": patch.technique,
            "summary": patch.summary,
            "policy_json": json.dumps(patch.policy_document, indent=2),
        }
        for patch in patches
    ]

    payload = json.dumps(
        {
            "nodes": nodes,
            "links": links,
            "paths": serialized_paths,
            "patches": serialized_patches,
        }
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Cloud IAM Privilege-Escalation Attack Graph</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; background: #0f172a; color: #e2e8f0; display: flex; height: 100vh; }}
    #canvas-wrap {{ flex: 2; position: relative; border-right: 1px solid #1e293b; }}
    #sidebar {{ flex: 1; padding: 20px; overflow-y: auto; background: #111827; }}
    h1 {{ font-size: 18px; margin: 0 0 8px; color: #38bdf8; }}
    h2 {{ font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; margin-top: 20px; }}
    .card {{ background: #1e293b; border-left: 4px solid #ef4444; padding: 12px; border-radius: 6px; margin-bottom: 12px; }}
    .card.patch {{ border-left-color: #10b981; }}
    .badge {{ display: inline-block; padding: 2px 6px; font-size: 11px; font-weight: 700; border-radius: 4px; background: #ef4444; color: #fff; }}
    pre {{ background: #020617; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; color: #a7f3d0; }}
    svg {{ width: 100%; height: 100%; }}
  </style>
</head>
<body>
  <div id="canvas-wrap">
    <svg id="graph" viewBox="0 0 900 620"></svg>
  </div>
  <div id="sidebar">
    <h1>Cloud IAM Attack Pathfinder</h1>
    <div id="stats"></div>
    <h2>Discovered Escalation Chains</h2>
    <div id="paths-list"></div>
    <h2>Automated Least-Privilege Patches</h2>
    <div id="patches-list"></div>
  </div>
  <script>
    const DATA = {payload};
    const svg = document.getElementById("graph");
    const NS = "http://www.w3.org/2000/svg";

    // Define directional arrowhead marker
    const defs = document.createElementNS(NS, "defs");
    defs.innerHTML = `<marker id="arrow" viewBox="0 0 10 10" refX="26" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
    </marker>`;
    svg.appendChild(defs);

    // Position nodes in columns by privilege tier (Users -> Roles -> Admin Sink)
    const positions = {{}};
    const users = DATA.nodes.filter(n => n.kind === "user");
    const roles = DATA.nodes.filter(n => n.kind === "role");
    const sinks = DATA.nodes.filter(n => n.kind === "sink");

    users.forEach((n, i) => positions[n.id] = {{ x: 160, y: 120 + i * 140 }});
    roles.forEach((n, i) => positions[n.id] = {{ x: 460, y: 120 + i * 140 }});
    sinks.forEach((n, i) => positions[n.id] = {{ x: 760, y: 260 + i * 140 }});

    // Draw directed escalation edges
    DATA.links.forEach(link => {{
      const s = positions[link.source];
      const t = positions[link.target];
      if (!s || !t) return;
      const line = document.createElementNS(NS, "line");
      line.setAttribute("x1", s.x); line.setAttribute("y1", s.y);
      line.setAttribute("x2", t.x); line.setAttribute("y2", t.y);
      line.setAttribute("stroke", "#ef4444");
      line.setAttribute("stroke-width", "2.5");
      line.setAttribute("marker-end", "url(#arrow)");
      svg.appendChild(line);

      const label = document.createElementNS(NS, "text");
      label.setAttribute("x", (s.x + t.x) / 2);
      label.setAttribute("y", (s.y + t.y) / 2 - 8);
      label.setAttribute("fill", "#fca5a5");
      label.setAttribute("font-size", "11");
      label.setAttribute("text-anchor", "middle");
      label.textContent = `${{link.technique}} (${{link.mitre_id}})`;
      svg.appendChild(label);
    }});

    // Draw principal and sink nodes
    DATA.nodes.forEach(node => {{
      const pos = positions[node.id];
      const g = document.createElementNS(NS, "g");
      const circle = document.createElementNS(NS, "circle");
      circle.setAttribute("cx", pos.x);
      circle.setAttribute("cy", pos.y);
      circle.setAttribute("r", 22);
      circle.setAttribute("fill", node.kind === "sink" ? "#dc2626" : (node.kind === "role" ? "#2563eb" : "#0d9488"));
      circle.setAttribute("stroke", "#f8fafc");
      circle.setAttribute("stroke-width", "2");

      const text = document.createElementNS(NS, "text");
      text.setAttribute("x", pos.x);
      text.setAttribute("y", pos.y + 38);
      text.setAttribute("fill", "#f8fafc");
      text.setAttribute("font-size", "12");
      text.setAttribute("font-weight", "600");
      text.setAttribute("text-anchor", "middle");
      text.textContent = node.label;

      g.appendChild(circle);
      g.appendChild(text);
      svg.appendChild(g);
    }});

    // Populate sidebar findings & JSON patches
    document.getElementById("stats").innerHTML =
      `<p>Principals Scanned: <strong>${{DATA.nodes.length - 1}}</strong> | Escalation Paths: <strong>${{DATA.paths.length}}</strong> | Patches: <strong>${{DATA.patches.length}}</strong></p>`;

    const pathsEl = document.getElementById("paths-list");
    DATA.paths.forEach(p => {{
      const chain = p.hops.map(h => `${{h.source}} --[${{h.technique}}]--> ${{h.target}}`).join("<br/>");
      pathsEl.innerHTML += `<div class="card"><span class="badge">${{p.severity}} (${{p.hop_count}} hops)</span> <strong>${{p.start_name}}</strong><br/><small>${{chain}}</small></div>`;
    }});

    const patchesEl = document.getElementById("patches-list");
    DATA.patches.forEach(patch => {{
      patchesEl.innerHTML += `<div class="card patch"><strong>${{patch.technique}}</strong><p style="font-size:12px">${{patch.summary}}</p><pre>${{patch.policy_json}}</pre></div>`;
    }});
  </script>
</body>
</html>
"""
    out = Path(output_path)
    out.write_text(html, encoding="utf-8")
    return out