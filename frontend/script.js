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
  show(box, bad ? "malware" : "safe", `${r.filename}: ${bad ? "Malware detected" : "No malware detected"}`);
});

setup("csv", "/predict", (box, r) => {
  const rows = r.results.map((x, i) => `Row ${i + 1}: ${x.verdict === "malware" ? "Malware" : "No malware"}`);
  let text = `${r.malware_count} of ${r.total} rows flagged as malware\n` + rows.join("\n");
  if (r.total > rows.length) text += `\nShowing the first ${rows.length} rows.`;
  show(box, r.malware_count ? "malware" : "safe", text);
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