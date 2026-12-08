// ===============================================================================
// PRAHO — SERVER-COMPUTED WIDTHS 📊
// ===============================================================================
//
// The CSP refuses inline style attributes (style-src-attr 'none', #206), so a
// progress bar whose width the server computes carries it as data-width-pct
// instead, and this module applies it through the CSSOM (el.style.width), which
// the CSP does not govern. Give the bar the w-0 class so it renders empty, not
// full, until this runs.
//
//   <div class="bg-blue-500 h-2 rounded-full w-0" data-width-pct="{{ pct }}"></div>
//
// Values are clamped to 0-100; a localised decimal comma is accepted. Re-applied
// after every htmx swap and settle, so swapped-in bars get their width too.
// ===============================================================================

(function () {
  'use strict';

  function percent(raw) {
    var value = parseFloat(String(raw).replace(',', '.'));
    if (!isFinite(value)) {
      return 0;
    }
    return Math.min(100, Math.max(0, value));
  }

  function applyWidths() {
    var bars = document.querySelectorAll('[data-width-pct]');
    for (var i = 0; i < bars.length; i++) {
      bars[i].style.width = percent(bars[i].getAttribute('data-width-pct')) + '%';
    }
  }

  window.prahoApplyDataWidths = applyWidths;

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', applyWidths);
  } else {
    applyWidths();
  }
  document.addEventListener('htmx:afterSwap', applyWidths);
  document.addEventListener('htmx:afterSettle', applyWidths);
})();
