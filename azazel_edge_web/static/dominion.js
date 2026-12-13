/* Presentation adapter only. Existing SENTINEL navigation and renderers remain authoritative. */
(function () {
  'use strict';
  var body = document.body;
  var rail = document.getElementById('sentinelTierNav');
  if (!rail) return;
  var buttons = Array.prototype.slice.call(rail.querySelectorAll('[data-direct-op]'));
  function sync() {
    buttons.forEach(function (button) {
      var active = body.getAttribute('data-tier-active') === 'operations' &&
        body.getAttribute('data-op-active') === button.getAttribute('data-direct-op');
      button.classList.toggle('dominion-selected', active);
      if (active) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    });
  }
  buttons.forEach(function (button) {
    button.addEventListener('click', function () {
      var tier = document.getElementById('sentinelTierOperations');
      var op = document.getElementById(button.getAttribute('data-direct-op') === 'soc' ? 'sentinelOpSoc' : 'sentinelOpNoc');
      if (tier && op) { tier.click(); op.click(); sync(); }
    });
  });
  new MutationObserver(sync).observe(body, {attributes:true, attributeFilter:['data-tier-active','data-op-active']});
  sync();
}());
