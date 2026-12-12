// The poster links straight to the MP4 when the dialog is unavailable.
const intro = document.querySelector(".intro-film");
const player = document.querySelector(".film-player");
if (intro && player?.showModal) {
  const video = player.querySelector("video");
  const caption = player.querySelector(".film-caption");
  const track = video.textTracks[0];
  if (track && caption) {
    track.mode = "hidden";
    track.addEventListener("cuechange", () => {
      const cue = track.activeCues?.[0];
      if (cue) caption.textContent = cue.text;
    });
  }
  intro.setAttribute("aria-haspopup", "dialog");
  intro.addEventListener("click", (event) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    player.showModal();
    if (!video.src) video.src = intro.href;
    video.play().catch(() => { /* Native controls remain available. */ });
  });
  const start = player.querySelector("a");
  if (start) {
    video.addEventListener("ended", () => { start.hidden = false; });
    video.addEventListener("play", () => { start.hidden = true; });
    start.addEventListener("click", () => player.close());
  }
  player.querySelector("button").addEventListener("click", () => player.close());
  player.addEventListener("click", (event) => {
    if (event.target === player) player.close();
  });
  player.addEventListener("close", () => {
    video.pause();
    video.currentTime = 0;
  });
}

// The same section links serve the desktop navigation and the mobile menu.
const menu = document.querySelector(".menu");
if (menu) {
  const nav = menu.closest("nav");
  const closeMenu = () => menu.setAttribute("aria-expanded", "false");
  menu.hidden = false;
  menu.addEventListener("click", () => {
    menu.setAttribute("aria-expanded", menu.getAttribute("aria-expanded") !== "true");
  });
  document.addEventListener("click", (event) => {
    if (!menu.contains(event.target)) closeMenu();
  });
  nav.addEventListener("focusout", (event) => {
    if (!nav.contains(event.relatedTarget)) closeMenu();
  });
  nav.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
      closeMenu();
      menu.focus();
    }
  });
  matchMedia("(max-width: 820px)").addEventListener("change", closeMenu);
}

// Each button copies only the visible value named by data-copy.
const copyContent = document.getElementById("copy-content");
const copyStatus = document.getElementById("copy-status");
let statusTimer;
function resetCopy() {
  clearTimeout(statusTimer);
  copyStatus.textContent = "";
  const previous = document.querySelector(".copy.done");
  if (previous) {
    previous.classList.remove("done");
    previous.querySelector("span").textContent = "Copy";
  }
}
document.querySelectorAll("button[data-copy]").forEach((button) => {
  const source = document.getElementById(button.dataset.copy);
  if (!source || !copyContent) return;
  button.append(copyContent.content.cloneNode(true));
  button.hidden = false;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(source.textContent.trim());
      resetCopy();
      button.querySelector("span").textContent = "Copied";
      button.classList.add("done");
      copyStatus.classList.remove("manual");
      copyStatus.textContent = "Copied " + button.getAttribute("aria-label").replace(/^Copy /, "") + ".";
      statusTimer = setTimeout(resetCopy, 1800);
    } catch {
      resetCopy();
      window.getSelection().selectAllChildren(source);
      copyStatus.classList.add("manual");
      copyStatus.textContent = "Text selected. Use your device’s Copy command.";
      statusTimer = setTimeout(resetCopy, 4000);
    }
  });
});

// Light and dark: the button flips the theme and remembers the choice.
const toggle = document.querySelector("button.theme");
if (toggle) {
  toggle.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("litepulse-theme", next); } catch { /* storage blocked: choice lasts for this page */ }
  });
}
