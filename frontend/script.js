const API = "http://127.0.0.1:8000";
const $ = id => document.getElementById(id);

// Pages: show the section named in the address, e.g. #test
function showPage() {
  const id = ["home", "test", "help", "contact"].includes(location.hash.slice(1)) ? location.hash.slice(1) : "home";
  document.querySelectorAll(".page").forEach(p => p.classList.toggle("show", p.id === id));
  document.querySelectorAll("nav a").forEach(a => a.classList.toggle("active", a.hash === "#" + id));
}
window.addEventListener("hashchange", showPage);
showPage();

// Buttons: send the chosen file to the backend
function show(box, type, text) {
  box.className = "box " + type;
  box.textContent = text;
}

function setup(name, path, render) {
  const input = $(name + "File"), button = $(name + "Btn"), box = $(name + "Result");
  input.onchange = () => { box.className = ""; box.textContent = ""; };
  button.onclick = async () => {
    const file = input.files[0];
    if (!file) return show(box, "error", "Choose a file first.");
    const data = new FormData();
    data.append("file", file);
    button.disabled = input.disabled = true;
    show(box, "", "> scanning...");
    try {
      const res = await fetch(API + path, { method: "POST", body: data });
      const json = await res.json();
      if (!res.ok) throw new Error(typeof json.detail === "string" ? json.detail : "Request failed");
      render(box, json);
    } catch (err) {
      show(box, "error", err instanceof TypeError ? "Cannot reach the backend. Is uvicorn running?" : err.message);
    } finally {
      button.disabled = input.disabled = false;
    }
  };
}

setup("scan", "/scan", (box, r) => {
  const bad = r.verdict === "malware";
  const x = r.report;
  const text = [
    `Verdict: ${bad ? "Malware detected" : "No malware detected"}`,
    `File: ${x.file_name}`,
    `Size: ${x.size_bytes} bytes`,
    `SHA-256: ${x.sha256}`,
    `Scanned (UTC): ${x.scanned_at_utc}`,
    `Architecture: ${x.architecture}`,
    "",
        "Top 5 features behind this score:",
    ...x.top_features.map(f => `  ${f.feature} = ${f.value} (pushed toward ${f.pushed_toward})`),
    "",
    "Sections (entropy above 7 can suggest packing):",
    ...x.sections.map(s => `  ${s.name}: ${s.entropy}`),
    `Imported DLLs: ${x.imported_dlls.join(", ") || "none"}`
  ].join("\n");
  show(box, bad ? "malware" : "safe", text);

  const button = document.createElement("button");
  button.className = "btn";
  button.textContent = "Download report";
  button.onclick = () => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    link.download = `MalvexAI-report-${x.file_name}.txt`;
    link.click();
    URL.revokeObjectURL(link.href);
  };
  box.append("\n", button);
});

setup("csv", "/predict", (box, r) => {
  const report = [];
  show(box, "", "");
  const line = (type, text) => {
    const div = document.createElement("div");
    div.className = type;
    div.textContent = text;
    box.append(div);
    report.push(text);
  };

  line("note", "CSV analysis report");
  line("note", `${r.malware_count} of ${r.total} rows flagged as malware`);
  r.results.forEach((x, i) => {
    const bad = x.verdict === "malware";
    line(bad ? "malware" : "safe", `Row ${i + 1}: ${bad ? "Malware" : "No malware"}`);
  });
  if (r.total > r.results.length) line("note", `Showing the first ${r.results.length} rows.`);

  const button = document.createElement("button");
  button.className = "btn";
  button.textContent = "Download report";
  button.onclick = () => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([report.join("\n")], { type: "text/plain" }));
    link.download = "MalvexAI-csv-report.txt";
    link.click();
    URL.revokeObjectURL(link.href);
  };
  box.append(button);
});

// Green code rain background
const canvas = $("rain"), ctx = canvas.getContext("2d");
let drops = [];
function resize() {
  canvas.width = innerWidth;
  canvas.height = innerHeight;
  drops = Array.from({ length: Math.ceil(innerWidth / 16) }, () => Math.random() * -50);
}
function draw() {
  ctx.fillStyle = "rgba(5, 8, 22, 0.1)";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#00e5ff";
  ctx.font = "15px monospace";
  drops.forEach((y, i) => {
    ctx.fillText(Math.random() > 0.5 ? "1" : "0", i * 16, y * 16);
    drops[i] = y * 16 > canvas.height && Math.random() > 0.975 ? 0 : y + 1;
  });
}
window.addEventListener("resize", resize);
resize();
if (!matchMedia("(prefers-reduced-motion: reduce)").matches) setInterval(draw, 60);