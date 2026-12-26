(() => {
  const tabs = document.querySelectorAll("[data-install-tab]");
  const panels = document.querySelectorAll("[data-install-panel]");

  function activate(os) {
    tabs.forEach((btn) => {
      const active = btn.getAttribute("data-install-tab") === os;
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.classList.toggle("active", active);
    });
    panels.forEach((panel) => {
      const active = panel.getAttribute("data-install-panel") === os;
      panel.hidden = !active;
    });
    const copyBtn = document.querySelector("[data-install-copy]");
    if (copyBtn) {
      copyBtn.setAttribute("data-copy-target", os === "windows" ? "install-cmd-windows" : "install-cmd-unix");
    }
  }

  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      activate(btn.getAttribute("data-install-tab"));
    });
  });

  if (tabs.length && typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent || "")) {
    activate("windows");
  }

  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    const defaultLabel = btn.textContent;
    const copiedLabel = btn.getAttribute("data-copied-label") || "Copied ✓";
    let timer = null;

    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      const text = (el.textContent || "").trim();
      if (!text) return;

      let ok = false;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        try {
          await navigator.clipboard.writeText(text);
          ok = true;
        } catch (_) {}
      }
      if (!ok) {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        try {
          ok = document.execCommand("copy");
        } catch (_) {}
        document.body.removeChild(ta);
      }

      if (ok) {
        btn.textContent = copiedLabel;
        btn.classList.add("copied");
        if (timer) clearTimeout(timer);
        timer = setTimeout(() => {
          btn.textContent = defaultLabel;
          btn.classList.remove("copied");
        }, 1800);
      }
    });
  });
})();
