document.addEventListener('alpine:init', function () {
  Alpine.data('autoDismiss', function (ms) {
    return {
      show: true,
      init: function () {
        var self = this;
        setTimeout(function () { self.show = false; }, ms || 5000);
      },
      dismiss: function () { this.show = false; },
    };
  });

  // Real tabs: the one owner of which panel shows. Tabs and panels (tab.html, tab_panel_attrs) carry their names in
  // data-*; the server marks the first selected tab, so the first paint and this state agree.
  Alpine.data('tabs', function () {
    return {
      selected: '',
      init: function () {
        var tab = this.$root.querySelector('[role="tab"][aria-selected="true"]') || this.$root.querySelector('[role="tab"]');
        this.selected = tab ? tab.dataset.tab : '';
      },
      isSelected: function (el) { return el.dataset.tab === this.selected; },
      isPanel: function (el) { return el.dataset.tabPanel === this.selected; },
      tabIndex: function (el) { return el.dataset.tab === this.selected ? 0 : -1; },
      tabClass: function (el) { return el.dataset.tab === this.selected ? el.dataset.activeClass : el.dataset.inactiveClass; },
      select: function (el) { this.selected = el.dataset.tab; },
      // Arrow keys wrap; Home and End go to the ends. Focus moves with the selection.
      onKeydown: function (event) {
        var list = event.currentTarget.closest('[role="tablist"]');
        var tabs = Array.prototype.slice.call(list.querySelectorAll('[role="tab"]'));
        var index = tabs.indexOf(event.currentTarget);
        var target = {
          ArrowRight: (index + 1) % tabs.length,
          ArrowLeft: (index - 1 + tabs.length) % tabs.length,
          Home: 0,
          End: tabs.length - 1,
        }[event.key];
        if (target === undefined) {
          return;
        }
        event.preventDefault();
        this.selected = tabs[target].dataset.tab;
        tabs[target].focus();
      },
    };
  });

  // A collapsible section_card (#787). data-open="true" opens it on render (the server's choice, e.g. the
  // section a step-up returned to); a URL fragment naming its id opens it on load and whenever a link
  // targets it, then scrolls it into view and moves focus to its heading. Without data-open it starts open.
  Alpine.data('collapsibleSection', function () {
    return {
      open: true,
      // The card element. $el is the element whose directive called the method: the card for init() and
      // @hashchange.window, but the toggle button for its @click, so methods read the card through $root.
      card: function () { return this.$root || this.$el; },
      init: function () {
        var card = this.card();
        var initial = card && card.dataset ? card.dataset.open : undefined;
        if (initial === 'false') { this.open = false; }
        this.openFromHash();
      },
      openFromHash: function () {
        var card = this.card();
        var id = card ? card.id : '';
        if (!id || window.location.hash !== '#' + id) { return; }
        this.open = true;
        var heading = document.getElementById(id + '-heading');
        if (card.scrollIntoView) { card.scrollIntoView({block: 'start'}); }
        if (heading && heading.focus) { heading.focus(); }
      },
      toggle: function () {
        this.open = !this.open;
        // Closing a card the URL names drops the fragment, so the same link opens it again (no hashchange otherwise).
        var card = this.card();
        var id = card ? card.id : '';
        if (!this.open && id && window.location.hash === '#' + id && window.history && window.history.replaceState) {
          window.history.replaceState(null, '', window.location.pathname + window.location.search);
        }
      },
      // A closed card shows only its header row: the divider and the gap below it belong to the open state.
      get headerClass() { return this.open ? 'border-b border-slate-600 pb-3 mb-4' : ''; },
      get expanded() { return this.open ? 'true' : 'false'; },
    };
  });

  Alpine.data('toast', function (autoDismiss) {
    return {
      show: false,
      init: function () {
        var self = this;
        this.$nextTick(function () { self.show = true; });
        if (autoDismiss > 0) {
          setTimeout(function () {
            self.show = false;
            setTimeout(function () { self.$el.remove(); }, 400);
          }, autoDismiss);
        }
      },
      dismiss: function () {
        var self = this;
        this.show = false;
        setTimeout(function () {
          var alert = self.$el.closest('[role=alert]');
          if (alert) { alert.remove(); }
        }, 400);
      },
    };
  });

  Alpine.data('navDropdown', function () {
      return {
          open: false,

          toggle() {
              this.open = !this.open;
          },

          get triggerClass() {
              return { 'text-white bg-slate-700': this.open };
          },

          get chevronClass() {
              return { 'rotate-180': this.open };
          }
      };
  });

  Alpine.data('dangerousActionModal', function () {
      return {
          show: false,
          title: '',
          message: '',
          confirmText: '',
          userInput: '',
          action: null,

          open(data) {
              const defaults = this.$root.dataset;
              this.title = data.title || defaults.defaultTitle;
              this.message = data.message || defaults.defaultMessage;
              this.confirmText = data.confirmText || defaults.defaultConfirmText;
              this.userInput = '';
              this.action = data.action;
              this.show = true;
          },

          close() {
              this.show = false;
              this.userInput = '';
              this.action = null;
          },

          confirm() {
              if (this.userInput === this.confirmText && this.action) {
                  this.action();
                  this.close();
              }
          },

          get isValid() {
              return this.userInput === this.confirmText;
          },

          onConfirmRequest(event) {
              this.open(event.detail);
          },

          submitIfValid() {
              if (this.isValid) {
                  this.confirm();
              }
          },

          get isInvalid() {
              return !this.isValid;
          },

          get confirmBtnClass() {
              return this.isValid ? 'bg-red-600 hover:bg-red-700 focus:ring-red-500' : 'bg-slate-600 cursor-not-allowed';
          }
      };
  });
});
