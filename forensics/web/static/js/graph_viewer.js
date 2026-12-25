/**
 * Attack-Path Graph Viewer (Vanilla JS Canvas Implementation)
 * PRD §10.3: Zero external CDN dependencies, fully offline, interactive.
 * Supports: Force simulation, dragging, zoom/pan, click-to-highlight event links.
 */

class AttackGraphViewer {
  constructor(canvasId, infoPanelId) {
    this.canvas = document.getElementById(canvasId);
    if (!this.canvas) return;
    this.ctx = this.canvas.getContext("2d");
    this.infoPanel = document.getElementById(infoPanelId);

    this.nodes = [];
    this.edges = [];
    this.nodeMap = new Map();

    this.transform = { x: 0, y: 0, scale: 1.0 };
    this.isDragging = false;
    this.draggedNode = null;
    this.lastMouse = { x: 0, y: 0 };
    this.selectedElement = null;

    this.colors = {
      ip: "#00f0ff",
      user: "#a371f7",
      host: "#2f81f7",
      process: "#e3b341",
      file: "#3fb950",
      default: "#8e9bb0",
    };

    this.initCanvasSize();
    this.setupEventListeners();
  }

  initCanvasSize() {
    const rect = this.canvas.parentElement.getBoundingClientRect();
    this.canvas.width = rect.width || 800;
    this.canvas.height = rect.height || 480;
  }

  loadGraph(graphData) {
    if (!graphData || !graphData.nodes) return;

    this.nodeMap.clear();
    const width = this.canvas.width;
    const height = this.canvas.height;

    // Position nodes using circle/grid layout initial placement
    const n = graphData.nodes.length;
    const radius = Math.min(width, height) * 0.35;
    const centerX = width / 2;
    const centerY = height / 2;

    this.nodes = graphData.nodes.map((rawNode, i) => {
      const angle = (i / Math.max(1, n)) * 2 * Math.PI;
      const node = {
        id: rawNode.id,
        label: rawNode.label || rawNode.id,
        type: rawNode.node_type || "default",
        value: rawNode.value || rawNode.id,
        x: centerX + radius * Math.cos(angle) + (Math.random() - 0.5) * 40,
        y: centerY + radius * Math.sin(angle) + (Math.random() - 0.5) * 40,
        vx: 0,
        vy: 0,
        radius: 18,
      };
      this.nodeMap.set(node.id, node);
      return node;
    });

    this.edges = (graphData.edges || []).map((e) => ({
      source: this.nodeMap.get(e.source),
      target: this.nodeMap.get(e.target),
      action: e.action || "",
      stage: e.stage || "",
      event_ids: e.event_ids || [],
    })).filter((e) => e.source && e.target);

    // Run basic relaxation layout
    this.relaxLayout(50);
    this.render();
  }

  relaxLayout(iterations) {
    const k = 80; // Ideal spring length
    for (let iter = 0; iter < iterations; iter++) {
      // Repulsion between all node pairs
      for (let i = 0; i < this.nodes.length; i++) {
        for (let j = i + 1; j < this.nodes.length; j++) {
          const n1 = this.nodes[i];
          const n2 = this.nodes[j];
          let dx = n2.x - n1.x;
          let dy = n2.y - n1.y;
          let dist = Math.hypot(dx, dy) || 1;
          if (dist < 250) {
            let force = (k * k) / dist;
            let fx = (dx / dist) * force * 0.05;
            let fy = (dy / dist) * force * 0.05;
            n1.x -= fx;
            n1.y -= fy;
            n2.x += fx;
            n2.y += fy;
          }
        }
      }

      // Spring attraction along edges
      for (const e of this.edges) {
        let dx = e.target.x - e.source.x;
        let dy = e.target.y - e.source.y;
        let dist = Math.hypot(dx, dy) || 1;
        let force = (dist - k) * 0.05;
        let fx = (dx / dist) * force;
        let fy = (dy / dist) * force;
        e.source.x += fx;
        e.source.y += fy;
        e.target.x -= fx;
        e.target.y -= fy;
      }
    }
  }

  render() {
    this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
    this.ctx.save();
    this.ctx.translate(this.transform.x, this.transform.y);
    this.ctx.scale(this.transform.scale, this.transform.scale);

    // Draw grid background dots
    this.drawGrid();

    // Draw Edges
    for (const e of this.edges) {
      this.drawEdge(e);
    }

    // Draw Nodes
    for (const n of this.nodes) {
      this.drawNode(n);
    }

    this.ctx.restore();
  }

  drawGrid() {
    this.ctx.fillStyle = "rgba(255, 255, 255, 0.03)";
    const step = 40;
    const minX = -this.transform.x / this.transform.scale;
    const maxX = minX + this.canvas.width / this.transform.scale;
    const minY = -this.transform.y / this.transform.scale;
    const maxY = minY + this.canvas.height / this.transform.scale;

    for (let x = Math.floor(minX / step) * step; x < maxX; x += step) {
      for (let y = Math.floor(minY / step) * step; y < maxY; y += step) {
        this.ctx.fillRect(x, y, 1.5, 1.5);
      }
    }
  }

  drawEdge(e) {
    const isSelected = this.selectedElement === e;
    this.ctx.strokeStyle = isSelected ? "#00f0ff" : "rgba(255, 255, 255, 0.25)";
    this.ctx.lineWidth = isSelected ? 2.5 : 1.2;

    const dx = e.target.x - e.source.x;
    const dy = e.target.y - e.source.y;
    const dist = Math.hypot(dx, dy) || 1;

    // Line starting/ending at node boundaries
    const startX = e.source.x + (dx / dist) * e.source.radius;
    const startY = e.source.y + (dy / dist) * e.source.radius;
    const endX = e.target.x - (dx / dist) * (e.target.radius + 6);
    const endY = e.target.y - (dy / dist) * (e.target.radius + 6);

    this.ctx.beginPath();
    this.ctx.moveTo(startX, startY);
    this.ctx.lineTo(endX, endY);
    this.ctx.stroke();

    // Arrow head
    const headLen = 8;
    const angle = Math.atan2(dy, dx);
    this.ctx.fillStyle = this.ctx.strokeStyle;
    this.ctx.beginPath();
    this.ctx.moveTo(endX, endY);
    this.ctx.lineTo(
      endX - headLen * Math.cos(angle - Math.PI / 6),
      endY - headLen * Math.sin(angle - Math.PI / 6)
    );
    this.ctx.lineTo(
      endX - headLen * Math.cos(angle + Math.PI / 6),
      endY - headLen * Math.sin(angle + Math.PI / 6)
    );
    this.ctx.closePath();
    this.ctx.fill();

    // Edge label (action or stage)
    if (e.action) {
      const midX = (startX + endX) / 2;
      const midY = (startY + endY) / 2;
      this.ctx.fillStyle = "rgba(14, 18, 27, 0.75)";
      this.ctx.fillRect(midX - 25, midY - 8, 50, 16);
      this.ctx.fillStyle = "#8e9bb0";
      this.ctx.font = "9px -apple-system, sans-serif";
      this.ctx.textAlign = "center";
      this.ctx.fillText(e.action.slice(0, 14), midX, midY + 3);
    }
  }

  drawNode(n) {
    const isSelected = this.selectedElement === n;
    const color = this.colors[n.type] || this.colors.default;

    // Node Outer Glow if selected
    if (isSelected) {
      this.ctx.beginPath();
      this.ctx.arc(n.x, n.y, n.radius + 5, 0, Math.PI * 2);
      this.ctx.fillStyle = "rgba(0, 240, 255, 0.25)";
      this.ctx.fill();
    }

    // Node Body
    this.ctx.beginPath();
    this.ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
    this.ctx.fillStyle = "#121824";
    this.ctx.fill();
    this.ctx.lineWidth = isSelected ? 3 : 2;
    this.ctx.strokeStyle = color;
    this.ctx.stroke();

    // Node Type Icon or Initials
    this.ctx.fillStyle = color;
    this.ctx.font = "bold 10px monospace";
    this.ctx.textAlign = "center";
    this.ctx.textBaseline = "middle";
    this.ctx.fillText(n.type.charAt(0).toUpperCase(), n.x, n.y);

    // Node Label
    this.ctx.fillStyle = "#f0f4fc";
    this.ctx.font = "11px -apple-system, sans-serif";
    this.ctx.textAlign = "center";
    this.ctx.fillText(n.label.slice(0, 22), n.x, n.y + n.radius + 12);
  }

  setupEventListeners() {
    this.canvas.addEventListener("mousedown", (evt) => {
      const pt = this.getCanvasPoint(evt);
      const clickedNode = this.getNodeAt(pt.x, pt.y);

      if (clickedNode) {
        this.draggedNode = clickedNode;
        this.selectedElement = clickedNode;
        this.showNodeInfo(clickedNode);
      } else {
        const clickedEdge = this.getEdgeAt(pt.x, pt.y);
        if (clickedEdge) {
          this.selectedElement = clickedEdge;
          this.showEdgeInfo(clickedEdge);
        } else {
          this.isDragging = true;
          this.selectedElement = null;
          this.clearInfoPanel();
        }
      }
      this.lastMouse = { x: evt.clientX, y: evt.clientY };
      this.render();
    });

    window.addEventListener("mousemove", (evt) => {
      const dx = evt.clientX - this.lastMouse.x;
      const dy = evt.clientY - this.lastMouse.y;
      this.lastMouse = { x: evt.clientX, y: evt.clientY };

      if (this.draggedNode) {
        this.draggedNode.x += dx / this.transform.scale;
        this.draggedNode.y += dy / this.transform.scale;
        this.render();
      } else if (this.isDragging) {
        this.transform.x += dx;
        this.transform.y += dy;
        this.render();
      }
    });

    window.addEventListener("mouseup", () => {
      this.draggedNode = null;
      this.isDragging = false;
    });

    this.canvas.addEventListener("wheel", (evt) => {
      evt.preventDefault();
      const zoomFactor = evt.deltaY < 0 ? 1.1 : 0.9;
      const newScale = Math.max(0.3, Math.min(3.0, this.transform.scale * zoomFactor));

      const rect = this.canvas.getBoundingClientRect();
      const mouseX = evt.clientX - rect.left;
      const mouseY = evt.clientY - rect.top;

      this.transform.x = mouseX - (mouseX - this.transform.x) * (newScale / this.transform.scale);
      this.transform.y = mouseY - (mouseY - this.transform.y) * (newScale / this.transform.scale);
      this.transform.scale = newScale;
      this.render();
    });
  }

  getCanvasPoint(evt) {
    const rect = this.canvas.getBoundingClientRect();
    const clientX = evt.clientX - rect.left;
    const clientY = evt.clientY - rect.top;
    return {
      x: (clientX - this.transform.x) / this.transform.scale,
      y: (clientY - this.transform.y) / this.transform.scale,
    };
  }

  getNodeAt(x, y) {
    for (const n of this.nodes) {
      if (Math.hypot(n.x - x, n.y - y) <= n.radius + 4) {
        return n;
      }
    }
    return null;
  }

  getEdgeAt(x, y) {
    for (const e of this.edges) {
      const dist = this.distToSegment(x, y, e.source.x, e.source.y, e.target.x, e.target.y);
      if (dist < 8) return e;
    }
    return null;
  }

  distToSegment(px, py, x1, y1, x2, y2) {
    const l2 = (x2 - x1) ** 2 + (y2 - y1) ** 2;
    if (l2 === 0) return Math.hypot(px - x1, py - y1);
    let t = ((px - x1) * (x2 - x1) + (py - y1) * (y2 - y1)) / l2;
    t = Math.max(0, Math.min(1, t));
    return Math.hypot(px - (x1 + t * (x2 - x1)), py - (y1 + t * (y2 - y1)));
  }

  showNodeInfo(node) {
    if (!this.infoPanel) return;
    this.infoPanel.innerHTML = `
      <div style="font-weight:700; color:#fff; font-size:14px; margin-bottom:6px;">Node: ${this.escape(node.label)}</div>
      <div style="font-size:12px; color:#8e9bb0; margin-bottom:4px;">Type: <span class="badge" style="color:${this.colors[node.type]}">${node.type}</span></div>
      <div style="font-size:12px; color:#8e9bb0; word-break:break-all;">Identifier: <code>${this.escape(node.value)}</code></div>
    `;
  }

  showEdgeInfo(edge) {
    if (!this.infoPanel) return;
    const eventsList = (edge.event_ids || []).map(
      (eid) => `<a href="/events/${eid}" class="badge badge-proposed" style="text-decoration:none; margin:2px;">#${eid}</a>`
    ).join(" ");

    this.infoPanel.innerHTML = `
      <div style="font-weight:700; color:#fff; font-size:14px; margin-bottom:6px;">Attack Transition</div>
      <div style="font-size:12px; color:#8e9bb0; margin-bottom:4px;">Path: <code>${this.escape(edge.source.label)}</code> &rarr; <code>${this.escape(edge.target.label)}</code></div>
      <div style="font-size:12px; color:#8e9bb0; margin-bottom:6px;">Stage: <span class="badge badge-high">${edge.stage || "unclassified"}</span> (${edge.action || "action"})</div>
      <div style="font-size:12px; color:#8e9bb0; margin-top:8px;">Supporting Evidence Events (${edge.event_ids.length}):<br><div style="margin-top:4px;">${eventsList || "None"}</div></div>
    `;
  }

  clearInfoPanel() {
    if (!this.infoPanel) return;
    this.infoPanel.innerHTML = `<span style="color:#5c687d; font-size:12px;">Click any graph node or transition edge to inspect supporting evidence.</span>`;
  }

  escape(str) {
    return String(str || "").replace(/[&<>"']/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]));
  }
}
