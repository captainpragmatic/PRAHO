// Portal-only Alpine.data components (registered on alpine:init; this file loads
// with defer, before alpine.min.js, so the listener is in place when Alpine boots).
document.addEventListener('alpine:init', function () {

  Alpine.data('cookieConsent', function () {
      return {
          showBanner: false,
          showPreferences: false,
          preferences: {
              essential: true,
              functional: false,
              analytics: false,
              marketing: false
          },

          get showMainBanner() {
              return !this.showPreferences;
          },

          init() {
              const consent = this.getConsentCookie();
              if (!consent) {
                  this.showBanner = true;
              } else {
                  this.preferences = { ...this.preferences, ...consent };
                  this.applyConsent();
              }

              window.showCookiePreferences = () => {
                  this.showBanner = true;
                  this.showPreferences = true;
              };

              // Retry any pending consent that failed to persist server-side
              this.retryPendingConsent();
          },

          getConsentCookie() {
              const cookies = document.cookie.split(';');
              for (let cookie of cookies) {
                  const [name, value] = cookie.trim().split('=');
                  if (name === 'cookie_consent') {
                      try {
                          return JSON.parse(decodeURIComponent(value));
                      } catch {
                          return null;
                      }
                  }
              }
              return null;
          },

          setConsentCookie(preferences) {
              const expires = new Date();
              expires.setFullYear(expires.getFullYear() + 1);
              document.cookie = `cookie_consent=${encodeURIComponent(JSON.stringify(preferences))};expires=${expires.toUTCString()};path=/;SameSite=Lax`;
          },

          acceptAll() {
              this.preferences = {
                  essential: true,
                  functional: true,
                  analytics: true,
                  marketing: true
              };
              this.saveAndClose('accepted_all');
          },

          acceptEssential() {
              this.preferences = {
                  essential: true,
                  functional: false,
                  analytics: false,
                  marketing: false
              };
              this.saveAndClose('accepted_essential');
          },

          rejectAll() {
              this.preferences = {
                  essential: true,
                  functional: false,
                  analytics: false,
                  marketing: false
              };
              this.saveAndClose('accepted_essential');
          },

          savePreferences() {
              this.saveAndClose('customized');
          },

          saveAndClose(status) {
              const data = {
                  ...this.preferences,
                  status: status,
                  timestamp: new Date().toISOString()
              };

              // Set cookie + hide banner immediately (optimistic UX)
              this.setConsentCookie(data);
              this.applyConsent();
              this.showBanner = false;
              this.showPreferences = false;

              // Persist to server; queue for retry if it fails
              this.sendConsentToServer(data);
          },

          applyConsent() {
              if (this.preferences.analytics) {
                  this.enableAnalytics();
              }

              window.dispatchEvent(new CustomEvent('cookieConsentUpdated', {
                  detail: this.preferences
              }));
          },

          enableAnalytics() {
              console.log('Analytics enabled');
          },

          async sendConsentToServer(data) {
              try {
                  const response = await fetch('/api/cookie-consent/', {
                      method: 'POST',
                      headers: {
                          'Content-Type': 'application/json',
                          'X-CSRFToken': this.getCsrfToken()
                      },
                      body: JSON.stringify(data)
                  });

                  if (!response.ok) {
                      this.queueForRetry(data);
                      return;
                  }

                  const result = await response.json();
                  if (!result.success) {
                      // Server returned 200 but Platform persistence failed
                      this.queueForRetry(data);
                  } else {
                      // Server confirmed — clear any pending retry
                      localStorage.removeItem('pendingCookieConsent');
                  }
              } catch (error) {
                  console.error('Error saving consent:', error);
                  this.queueForRetry(data);
              }
          },

          queueForRetry(data) {
              try {
                  localStorage.setItem('pendingCookieConsent', JSON.stringify(data));
              } catch (e) {
                  // localStorage unavailable (private browsing) — best-effort only
              }
          },

          async retryPendingConsent() {
              try {
                  const pending = localStorage.getItem('pendingCookieConsent');
                  if (!pending) return;
                  const data = JSON.parse(pending);
                  await this.sendConsentToServer(data);
              } catch (e) {
                  // Silent — will retry on next page load
              }
          },

          getCsrfToken() {
              const cookies = document.cookie.split(';');
              for (let cookie of cookies) {
                  const [name, value] = cookie.trim().split('=');
                  if (name === 'csrftoken') {
                      return value;
                  }
              }
              return '';
          }
      };
  });

  Alpine.data('miniCart', function (initialOpen) {
    return {
      miniCartOpen: initialOpen,
      toggle() {
        this.miniCartOpen = !this.miniCartOpen;
      },
    };
  });

  // Billing period toggle (monthly / annual) — product_catalog.html.
  Alpine.data('billingToggle', function () {
    return {
      billingPeriod: 'monthly',
      tabClass(period) {
        return this.billingPeriod === period
          ? 'bg-blue-600 text-white shadow'
          : 'text-slate-400 hover:text-slate-200';
      },
      isPeriod(period) {
        return this.billingPeriod === period;
      },
    };
  });

  // Add-to-cart success toast trigger — partials/cart_updated.html.
  // The message is dynamic and Django-rendered, so it stays in the template on
  // data-toast-message (a static JS file is never template-rendered) and is read
  // here from the element dataset.
  Alpine.data('toastTrigger', function () {
    return {
      init() {
        if (window.showToast) {
          window.showToast('success', this.$el.dataset.toastMessage);
        }
      },
    };
  });

  Alpine.data('checkoutPayment', function () {
    return {
      paymentMethod: 'card',
      get isCard() {
        return this.paymentMethod === 'card';
      },
      get isBankTransfer() {
        return this.paymentMethod === 'bank_transfer';
      },
    };
  });

  // orders/partials/copy_value.html — copy-to-clipboard widget (the IBAN and payment-reference buttons
  // on the order confirmation). The value and the two title labels arrive as data-* attributes on the
  // x-data root, never as JS string literals in the expression: the CSP build's parser does not decode
  // escapejs's \uXXXX escapes, so `-` reached the clipboard as `u002D` (#206).
  Alpine.data('copyToClipboard', function () {
    return {
      text: '',
      copiedLabel: '',
      copyLabel: '',
      copied: false,
      init() {
        // $el is the x-data root here; in copy() and the title getter it is the clicked button.
        var data = this.$el.dataset;
        this.text = data.copyValue || '';
        this.copiedLabel = data.copiedLabel || '';
        this.copyLabel = data.copyLabel || '';
      },
      copy() {
        var self = this;
        navigator.clipboard.writeText(this.text).then(function () {
          self.copied = true;
          setTimeout(function () {
            self.copied = false;
          }, 2000);
        });
      },
      get title() {
        return this.copied ? this.copiedLabel : this.copyLabel;
      },
      get notCopied() {
        return !this.copied;
      },
    };
  });

  // services/partials/file_access.html (#787): ask the two address names who this browser is. Each answers with the
  // caller's address as Caddy saw it ({remote_host}); only a public address of the expected family is kept, and an
  // IPv4-mapped IPv6 answer becomes IPv4. The form then reloads the section with them.
  Alpine.data('addressDetection', function () {
    return {
      init() {
        var form = this.$el;
        var asks = [[form.dataset.v4Url, 4], [form.dataset.v6Url, 6]];
        var found = [];
        var pending = asks.length;
        var done = function () {
          pending -= 1;
          if (pending > 0) {
            return;
          }
          if (!found.length) {
            return; // nothing to offer: the section stays as it is, manual entry included
          }
          found.forEach(function (address) {
            var input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'client_address';
            input.value = address;
            form.appendChild(input);
          });
          // Issued from here rather than through an hx-trigger listener, which HTMX may not have attached yet.
          window.htmx.ajax('GET', form.dataset.detectedUrl, { source: form, target: '#file-access-body', swap: 'innerHTML' });
        };
        asks.forEach(function (ask) {
          if (!ask[0]) {
            done();
            return;
          }
          var controller = new AbortController();
          var timer = setTimeout(function () { controller.abort(); }, 3000); // a slow name never holds the section
          fetch(ask[0], { method: 'GET', mode: 'cors', credentials: 'omit', cache: 'no-store', signal: controller.signal })
            .then(function (response) { return response.ok ? response.text() : ''; })
            .then(function (text) {
              var address = window.prahoClientAddress(text, ask[1]);
              if (address && found.indexOf(address) < 0) {
                found.push(address);
              }
            })
            .catch(function () {})
            .then(function () {
              clearTimeout(timer);
              done();
            });
        });
      },
    };
  });

  Alpine.data('justAddedHighlight', function () { return { init() { var self = this; setTimeout(function () { self.$el.classList.remove('bg-green-900/30'); }, 2000); } }; });

});

// The browser side of #787's address check, kept out of Alpine so it can be tested on its own.
// Returns the address the name saw ("198.51.100.7", or an IPv6 address written in full), or "" for anything that is
// not a public address of the expected family. The portal suggests the IPv6 /64 and checks every value again.
(function () {
  function ipv4(text) {
    var parts = text.split('.');
    if (parts.length !== 4) {
      return null;
    }
    var bytes = [];
    for (var i = 0; i < 4; i += 1) {
      if (!/^(0|[1-9][0-9]{0,2})$/.test(parts[i]) || Number(parts[i]) > 255) {
        return null;
      }
      bytes.push(Number(parts[i]));
    }
    return bytes;
  }
  function publicIpv4(b) {
    var a = b[0];
    var c = b[1];
    if (a === 0 || a === 10 || a === 127 || a >= 224) { return false; }
    if (a === 100 && c >= 64 && c <= 127) { return false; }
    if (a === 169 && c === 254) { return false; }
    if (a === 172 && c >= 16 && c <= 31) { return false; }
    if (a === 192 && c === 168) { return false; }
    if (a === 192 && c === 0 && (b[2] === 0 || b[2] === 2)) { return false; }
    if (a === 198 && (c === 18 || c === 19)) { return false; }
    if (a === 198 && c === 51 && b[2] === 100) { return false; }
    if (a === 203 && c === 0 && b[2] === 113) { return false; }
    return true;
  }
  function ipv6Groups(text) {
    if (!/^[0-9a-fA-F:.]+$/.test(text) || text.split('::').length > 2) {
      return null;
    }
    var halves = text.split('::');
    var head = halves[0] ? halves[0].split(':') : [];
    var tail = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
    var last = tail.length ? tail[tail.length - 1] : head[head.length - 1];
    var mapped = null;
    if (last && last.indexOf('.') >= 0) {
      mapped = ipv4(last);
      if (!mapped) {
        return null;
      }
      if (tail.length) { tail.pop(); } else { head.pop(); }
      tail = tail.concat([((mapped[0] << 8) | mapped[1]).toString(16), ((mapped[2] << 8) | mapped[3]).toString(16)]);
    }
    var missing = 8 - head.length - tail.length;
    if ((halves.length === 1 && missing !== 0) || missing < 0) {
      return null;
    }
    var groups = head.concat(new Array(halves.length > 1 ? missing : 0).fill('0'), tail);
    for (var i = 0; i < groups.length; i += 1) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) {
        return null;
      }
      groups[i] = parseInt(groups[i], 16);
    }
    return groups.length === 8 ? groups : null;
  }
  window.prahoClientAddress = function (raw, family) {
    var text = String(raw || '').trim();
    if (!text || text.length > 64) {
      return '';
    }
    var v4 = ipv4(text);
    if (v4) {
      return family === 4 && publicIpv4(v4) ? v4.join('.') : '';
    }
    var g = ipv6Groups(text);
    if (!g) {
      return '';
    }
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
      var mapped = [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255];
      return publicIpv4(mapped) ? mapped.join('.') : '';
    }
    // Global unicast only (2000::/3), and not the documentation range 2001:db8::/32.
    if (family !== 6 || (g[0] & 0xe000) !== 0x2000 || (g[0] === 0x2001 && g[1] === 0x0db8)) {
      return '';
    }
    return g.map(function (n) { return n.toString(16); }).join(':');
  };
})();

// A secret shown on a page (#787: the SFTP password) leaves it when the page is hidden, so a page the browser keeps
// for Back never shows it again. The pages themselves are no-store, which keeps most browsers from keeping them.
window.addEventListener('pagehide', function () {
  document.querySelectorAll('[data-clear-on-pagehide]').forEach(function (element) {
    element.remove();
  });
});
