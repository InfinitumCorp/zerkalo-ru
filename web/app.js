// Zerkalo Russia page: talks only to this server (connect-src 'self').
(() => {
  const $ = (id) => document.getElementById(id);
  const api = async (path, opts = {}) => {
    const token = window.CumulusID && window.CumulusID.token();
    const r = await fetch(path, { ...opts, headers: { ...(opts.headers || {}), authorization: `Bearer ${token}`, "content-type": "application/json" } });
    const body = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
    if (!r.ok) throw new Error((body && body.error) || `HTTP ${r.status}`);
    return body;
  };
  const pct = (x) => (typeof x === "number" ? `${Math.round(x * 100)}%` : "");
  let timer = null;

  async function list() {
    const { runs } = await api("/v1/runs");
    const ul = $("runs");
    ul.replaceChildren(...runs.map((r) => {
      const li = document.createElement("li");
      const t = document.createElement("strong"); t.textContent = r.name || r.id;
      const s = document.createElement("span"); s.className = `st st-${r.status}`; s.textContent = r.status;
      li.append(t, " ", s);
      if (r.status === "done") {
        const d = document.createElement("p");
        d.textContent = `${r.headline || ""} ${pct(r.baseline)} → ${pct(r.final)}`.trim();
        const b = document.createElement("button"); b.type = "button"; b.textContent = "Open report";
        b.addEventListener("click", () => show(r.id));
        li.append(d, b);
      } else if (r.status === "failed") {
        const d = document.createElement("p"); d.className = "err"; d.textContent = r.error || "failed"; li.append(d);
      }
      if (r.status === "done" || r.status === "failed") {
        const x = document.createElement("button"); x.type = "button"; x.className = "quiet"; x.textContent = "Delete";
        x.addEventListener("click", async () => { await api(`/v1/runs/${r.id}/delete`, { method: "POST", body: "{}" }); list(); });
        li.append(x);
      }
      return li;
    }));
    clearTimeout(timer);
    if (runs.some((r) => r.status === "queued" || r.status === "running")) timer = setTimeout(list, 15000);
  }

  async function show(id) {
    const { url } = await api(`/v1/runs/${id}/report`);
    const f = $("report"); f.src = url; f.hidden = false; f.scrollIntoView({ behavior: "smooth" });
  }

  $("new").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target); const v = (k) => f.get(k);
    const body = {
      name: v("name"), proposition: v("proposition"), goal: v("goal"), context: v("context"), brief: v("brief"),
      language: v("language"), n_agents: +v("n_agents"), n_llm_agents: +v("n_llm_agents"), rounds: +v("rounds"),
      premise: { source: v("source"), text: v("text"), stance: +v("stance"), reach: +v("reach"), inject_round: +v("inject_round") },
    };
    $("msg").textContent = "Starting…";
    try { await api("/v1/runs", { method: "POST", body: JSON.stringify(body) }); $("msg").textContent = "Queued. Runs take a while on the local model; this list refreshes itself."; list(); }
    catch (err) { $("msg").textContent = err.message; }
  });

  window.addEventListener("cumulus-id", (e) => {
    const signedIn = !!e.detail;
    $("in").hidden = !signedIn;
    $("out").querySelector(".muted").hidden = signedIn;
    if (signedIn) list().catch((err) => { $("msg").textContent = err.message; });
  });
})();
