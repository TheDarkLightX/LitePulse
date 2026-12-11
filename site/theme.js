// Runs before the page draws so a saved dark or light choice applies without a flash.
// With no saved choice the page follows the system setting.
(() => {
  let saved = null;
  try { saved = localStorage.getItem("litepulse-theme"); } catch { /* storage blocked: follow the system */ }
  const dark = saved ? saved === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "dark" : "light";
})();
