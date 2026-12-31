/* Hash navigation only: no completion gates, API requests or persistent learner data. */
(() => {
  "use strict";
  const panels = Array.from(document.querySelectorAll(".education-step"));
  const links = Array.from(document.querySelectorAll("[data-step]"));
  const position = document.getElementById("step-position");
  const steps = panels.map(panel => panel.id);
  if (!panels.length || !position) return;

  function showStep(focusHeading) {
    const requested = window.location.hash.slice(1);
    const id = steps.includes(requested) ? requested : steps[0];
    panels.forEach(panel => { panel.hidden = panel.id !== id; });
    links.forEach(link => {
      if (link.dataset.step === id) link.setAttribute("aria-current", "step");
      else link.removeAttribute("aria-current");
    });
    const index = steps.indexOf(id);
    position.textContent = `STEP ${String(index + 1).padStart(2, "0")} / 05`;
    const heading = document.getElementById(id).querySelector("h1");
    document.title = `SeRO | ${links[index].textContent.replace(/^\s*\d+/, "").trim()}`;
    if (focusHeading) {
      heading.focus({ preventScroll: true });
      window.scrollTo({ top: 0, behavior: "instant" });
    }
  }

  document.body.classList.add("enhanced");
  showStep(false);
  window.addEventListener("hashchange", () => showStep(true));
})();
