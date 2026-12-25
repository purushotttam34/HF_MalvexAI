const API = "http://127.0.0.1:8000";
const PAGES = ["home", "test", "threats", "help", "contact", "download"];
const $ = id => document.getElementById(id);

// ---------- Pages: show the section named in the address, e.g. #test ----------
function showPage() {
  const name = location.hash.slice(1);
  const id = PAGES.includes(name) ? name : "home";
  document.querySelectorAll(".page").forEach(p => p.classList.toggle("show", p.id === id));
  document.querySelectorAll("nav a").forEach(a => a.classList.toggle("active", a.hash === "#" + id));
}
window.addEventListener("hashchange", showPage);
showPage();

// ---------- Helpers ----------
function show(box, type, text) {
  box.className = "box " + type;
  box.textContent = text;
}

function makePdf(text) {
  const doc = new window.jspdf.jsPDF({ unit: "mm", format: "a4" });
  doc.setFont("helvetica", "bold").setFontSize(16).text("MalvexAI Report", 15, 18);
  doc.setFont("courier", "normal").setFontSize(10);
  let y = 28;
  for (const line of doc.splitTextToSize(text, 180)) {
    if (y > 282) { doc.addPage(); y = 18; }
    doc.text(line, 15, y);
    y += 5;
  }
  return doc;
}

function addDownload(box, text, filename) {
  const button = document.createElement("button");
  button.className = "btn";
  button.textContent = "Download PDF report";
  button.onclick = () => {
    if (!window.jspdf) return alert("The PDF library did not load. Check your internet connection and reload.");
    makePdf(text).save(filename);
  };
  box.append("\n", button);
}

// ---------- Send the chosen file to the backend ----------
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

// ---------- Scan counter (saved in this browser) ----------
let totalScans = Number(localStorage.getItem("totalScans")) || 0;
$("totalScans").textContent = totalScans;
function countScan() {
  $("totalScans").textContent = ++totalScans;
  localStorage.setItem("totalScans", totalScans);
}

// ---------- Feedback: saved to feedback.csv by the backend ----------
function addFeedback(box, file, verdict) {
  const row = document.createElement("div");
  row.append("Was this result right? ");
  const status = document.createElement("span");
  const buttons = ["Correct", "Wrong"].map(answer => {
    const button = document.createElement("button");
    button.className = "btn";
    button.textContent = answer;
    button.onclick = async () => {
      // label: 0 = malware, 1 = legitimate
      const isMalware = (verdict === "malware") === (answer === "Correct");
      const data = new FormData();
      data.append("file", file);
      data.append("label", isMalware ? 0 : 1);
      buttons.forEach(b => (b.disabled = true));
      try {
        const res = await fetch(API + "/feedback", { method: "POST", body: data });
        if (!res.ok) throw new Error();
        status.textContent = "\n" + " Thank you for your feedback.";
      } catch {
        status.textContent = " Could not save. Please try again.";
        buttons.forEach(b => (b.disabled = false));
      }
    };
    return button;
  });
  row.append(...buttons, status);
  box.append(row);
}

// ---------- File scan report ----------
setup("scan", "/scan", (box, r) => {
  const bad = r.verdict === "malware";
  const x = r.report;
  countScan();
  const text = [
    `Verdict: ${bad ? "Malware detected" : "No malware detected"}`,
    `File: ${x.file_name}`,
    `Size: ${x.size_bytes} bytes`,
    `SHA-256: ${x.sha256}`,
    `SHA-1: ${x.sha1}`,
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
    const safe = Math.round((1 - r.malware_probability) * 100);
  const point = (v, radius) => {
    const a = Math.PI * (1 - v / 100);
    return [100 + radius * Math.cos(a), 100 - radius * Math.sin(a)];
  };
  let marks = "";
  for (let v = 0; v <= 100; v += 10) {
    const [x1, y1] = point(v, 74), [x2, y2] = point(v, 82), [tx, ty] = point(v, 62);
    marks += `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="#d6f6ff" stroke-width="2"/>
      <text x="${tx}" y="${ty + 3}" text-anchor="middle" font-size="8" fill="#d6f6ff">${v}</text>`;
  }
  const [nx, ny] = point(safe, 70);
  const meter = document.createElement("div");
  meter.className = "meter";
  meter.innerHTML = `<svg viewBox="0 0 200 135" role="img" aria-label="Safety score ${safe} out of 100">
    <path d="M12 100 A88 88 0 0 1 100 12" fill="none" stroke="#ff4d6d" stroke-width="8"/>
    <path d="M100 12 A88 88 0 0 1 188 100" fill="none" stroke="#4ade80" stroke-width="8"/>
    ${marks}
    <line x1="100" y1="100" x2="${nx}" y2="${ny}" stroke="#00e5ff" stroke-width="3" stroke-linecap="round"/>
    <circle cx="100" cy="100" r="6" fill="#00e5ff"/>
    <text x="100" y="128" text-anchor="middle" font-size="14" font-weight="bold" fill="currentColor">Safety score: ${safe}</text>
  </svg>`;
  box.prepend(meter);
    if (bad) {
    const item = document.createElement("li");
    item.className = "malware";
    item.textContent = `${x.file_name} (${x.scanned_at_utc})`;
    $("detected").append(item);
  }

   
  addDownload(box, text, `MalvexAI-report-${x.file_name}.pdf`);
  addFeedback(box, $("scanFile").files[0], r.verdict);
});

// ---------- CSV report ----------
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
  addDownload(box, report.join("\n"), "MalvexAI-csv-report.pdf");
});

// ---------- Code rain background ----------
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
// Copy button for each command box
document.querySelectorAll("pre").forEach(pre => {
  const button = document.createElement("button");
  button.className = "btn";
  button.textContent = "Copy";
  button.onclick = async () => {
    await navigator.clipboard.writeText(pre.textContent.trim());
    button.textContent = "Copied!";
    setTimeout(() => (button.textContent = "Copy"), 1500);
  };
  pre.before(button);
});