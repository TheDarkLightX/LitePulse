// The poster links straight to the MP4 when the dialog is unavailable.
const intro = document.querySelector(".intro-film");
const player = document.querySelector(".film-player");
if (intro && player?.showModal) {
  const video = player.querySelector("video");
  intro.setAttribute("aria-haspopup", "dialog");
  intro.addEventListener("click", (event) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    player.showModal();
    if (!video.src) video.src = intro.href;
    video.play().catch(() => { /* Native controls remain available. */ });
  });
  player.querySelector("button").addEventListener("click", () => player.close());
  player.addEventListener("click", (event) => {
    if (event.target === player) player.close();
  });
  player.addEventListener("close", () => {
    video.pause();
    video.currentTime = 0;
  });
}

// Copy buttons: each button names the id of the element whose text it copies.
document.querySelectorAll("button[data-copy]").forEach((button) => {
  button.addEventListener("click", async () => {
    const source = document.getElementById(button.dataset.copy);
    if (!source || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(source.textContent.trim());
      button.textContent = "Copied";
      button.classList.add("done");
    } catch {
      button.textContent = "Select and copy";
    }
    // Reset after a short pause so the button can be used again; a presentation choice, not a limit.
    setTimeout(() => {
      button.textContent = "Copy";
      button.classList.remove("done");
    }, 1600);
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
