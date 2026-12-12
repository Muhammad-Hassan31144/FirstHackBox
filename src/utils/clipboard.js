export async function copyToClipboard(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch {
    let area; const previous = document.activeElement;
    try { area = document.createElement('textarea'); area.value = text; area.style.position = 'fixed'; area.style.left = '-9999px'; document.body.appendChild(area); area.select(); return document.execCommand('copy') === true; } catch { return false; } finally { area?.remove(); previous?.focus?.(); }
  }
}
