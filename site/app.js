(() => {
  const btn = document.getElementById("copy-contract-btn");
  const codeEl = document.getElementById("contract-id-code");
  if (!btn || !codeEl) return;

  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch {
        // fallback below
      }
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  let resetTimer = null;
  btn.addEventListener("click", async () => {
    const id = (codeEl.textContent || "").trim();
    if (!id) return;
    const ok = await copyText(id);
    if (!ok) return;
    const dict = window.__geolatticeSiteDict || {};
    btn.textContent = dict.copied || "Copied!";
    btn.classList.add("copied");
    if (resetTimer) clearTimeout(resetTimer);
    resetTimer = setTimeout(() => {
      const latest = window.__geolatticeSiteDict || {};
      btn.textContent = latest.copy || "Copy";
      btn.classList.remove("copied");
    }, 1800);
  });
})();
