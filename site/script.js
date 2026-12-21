/* PackieAI landing page interactions: mobile nav, reveal animations, active section, copy button. */
(function () {
  'use strict';

  var header = document.querySelector('.site-header');
  var navToggle = document.getElementById('nav-toggle');
  var navLinks = document.getElementById('primary-nav');

  function closeNav() {
    if (!navLinks || !navToggle) return;
    navLinks.classList.remove('open');
    navToggle.setAttribute('aria-expanded', 'false');
    navToggle.setAttribute('aria-label', 'Open navigation menu');
  }

  if (navToggle && navLinks) {
    navToggle.addEventListener('click', function () {
      var open = navLinks.classList.toggle('open');
      navToggle.setAttribute('aria-expanded', open ? 'true' : 'false');
      navToggle.setAttribute('aria-label', open ? 'Close navigation menu' : 'Open navigation menu');
    });
    navLinks.addEventListener('click', function (event) {
      if (event.target && event.target.closest('a')) closeNav();
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') closeNav();
    });
  }

  function onScroll() {
    if (header) header.classList.toggle('scrolled', window.scrollY > 12);
  }
  onScroll();
  window.addEventListener('scroll', onScroll, { passive: true });

  // Scroll reveal. Content stays visible if JavaScript or IntersectionObserver is unavailable.
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var revealItems = document.querySelectorAll('[data-reveal]');
  if (!reduceMotion && 'IntersectionObserver' in window && revealItems.length) {
    revealItems.forEach(function (el) { el.classList.add('will-reveal'); });
    var revealObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-visible');
          revealObserver.unobserve(entry.target);
        }
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
    revealItems.forEach(function (el) { revealObserver.observe(el); });
  }

  // Highlight the nav link for the section in view.
  var sections = Array.prototype.slice.call(document.querySelectorAll('main section[id]'));
  var navAnchors = Array.prototype.slice.call(document.querySelectorAll('.nav-links a[href^="#"]'));
  if ('IntersectionObserver' in window && sections.length && navAnchors.length) {
    var sectionObserver = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        var id = entry.target.getAttribute('id');
        navAnchors.forEach(function (link) {
          var active = link.getAttribute('href') === '#' + id;
          link.classList.toggle('active', active);
          if (active) link.setAttribute('aria-current', 'true');
          else link.removeAttribute('aria-current');
        });
      });
    }, { rootMargin: '-35% 0px -55% 0px' });
    sections.forEach(function (section) { sectionObserver.observe(section); });
  }

  // Live feed: approved conversations from the PackieAI public API.
  // Defense in depth: scrub phone numbers again in the browser before rendering.
  var feedEl = document.getElementById('showcase-feed');
  var refreshBtn = document.getElementById('showcase-refresh');
  var updatedEl = document.getElementById('showcase-updated');
  var feedTimer = null;

  function scrubPhones(value) {
    var text = String(value == null ? '' : value);
    return text.replace(/(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{2,4}\)?[\s.\-]?){2,4}\d{2,4}/g, function (match) {
      var digits = match.replace(/\D/g, '');
      if (digits.length < 10 || digits.length > 15) return match;
      if (/^\d{1,2}[.\/-]\d{1,2}[.\/-]\d{2,4}$/.test(match.trim())) return match;
      return '[phone number hidden]';
    });
  }

  function escHtml(value) {
    return scrubPhones(value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  }

  function feedApiBase() {
    if (feedEl && feedEl.getAttribute('data-api-base')) return feedEl.getAttribute('data-api-base').replace(/\/$/, '');
    return 'https://scam.packieai.help';
  }

  function renderShowcase(data) {
    if (!feedEl) return;
    var items = data && Array.isArray(data.items) ? data.items : [];
    if (updatedEl) {
      updatedEl.textContent = items.length
        ? items.length + ' approved ' + (items.length === 1 ? 'conversation' : 'conversations') + ' · phone numbers removed'
        : 'Phone numbers and private data removed';
    }
    if (!items.length) {
      feedEl.innerHTML = '<div class="showcase-empty">No approved conversations yet. Approved stories will appear here as soon as an administrator publishes them.</div>';
      return;
    }
    feedEl.innerHTML = items.slice(0, 12).map(function (item) {
      var badges = [];
      if (item.channel) badges.push('<span class="showcase-badge">' + escHtml(item.channel) + '</span>');
      if (item.persona) badges.push('<span class="showcase-badge accent">' + escHtml(item.persona) + '</span>');
      if (item.classification) badges.push('<span class="showcase-badge warn">' + escHtml(item.classification) + '</span>');
      if (item.category) badges.push('<span class="showcase-badge">' + escHtml(item.category) + '</span>');
      var messages = (Array.isArray(item.messages) ? item.messages : []).map(function (m) {
        var isScammer = m && m.role === 'scammer';
        var who = isScammer ? 'Scammer' : (item.persona || 'PackieAI persona');
        return '<div class="bubble ' + (isScammer ? 'in' : 'out') + '"><span class="who">' + escHtml(who) + '</span>' + escHtml(m && m.text) + '</div>';
      }).join('');
      var indicators = (Array.isArray(item.indicators) ? item.indicators : []).filter(function (ind) {
        return ind && ind.kind !== 'phone';
      }).map(function (ind) {
        return '<span class="chip">' + escHtml(ind.label || ind.kind || 'Indicator') + ': ' + escHtml(ind.value || '') + '</span>';
      }).join('');
      return '<article class="showcase-card">' +
        '<div class="showcase-card-head">' +
          '<div class="showcase-badges">' + badges.join('') + '</div>' +
          '<h3>' + escHtml(item.title || 'Honeypot conversation') + '</h3>' +
          (item.summary ? '<p>' + escHtml(item.summary) + '</p>' : '') +
        '</div>' +
        '<div class="showcase-thread">' + messages + '</div>' +
        (indicators ? '<div class="showcase-indicators">' + indicators + '</div>' : '') +
        '<div class="showcase-footer"><span>Phone numbers hidden</span>' +
          '<span>' + (item.published_at ? 'Approved ' + escHtml(item.published_at) : 'Approved by an administrator') + '</span></div>' +
      '</article>';
    }).join('');
  }

  function loadShowcase() {
    if (!feedEl) return;
    if (feedEl.children.length && !feedEl.querySelector('.showcase-card') && refreshBtn) refreshBtn.textContent = 'Loading...';
    var controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = controller ? window.setTimeout(function () { controller.abort(); }, 9000) : null;
    fetch(feedApiBase() + '/api/public/showcase?limit=12', {
      method: 'GET',
      mode: 'cors',
      credentials: 'omit',
      cache: 'no-store',
      signal: controller ? controller.signal : undefined
    }).then(function (response) {
      if (!response.ok) throw new Error('feed ' + response.status);
      return response.json();
    }).then(function (data) {
      if (timer) window.clearTimeout(timer);
      renderShowcase(data);
      if (refreshBtn) refreshBtn.textContent = 'Refresh';
    }).catch(function () {
      if (timer) window.clearTimeout(timer);
      if (updatedEl) updatedEl.textContent = 'Live feed unavailable right now';
      if (refreshBtn) refreshBtn.textContent = 'Refresh';
      if (!feedEl.querySelector('.showcase-card')) {
        feedEl.innerHTML = '<div class="showcase-empty">The live feed is unavailable right now. Approved conversations will appear here when the connection returns.</div>';
      }
    });
  }

  if (feedEl) {
    loadShowcase();
    if (refreshBtn) refreshBtn.addEventListener('click', loadShowcase);
    feedTimer = window.setInterval(loadShowcase, 90000);
    window.addEventListener('beforeunload', function () {
      if (feedTimer) window.clearInterval(feedTimer);
    });
  }

  // Copy-to-clipboard for the self-host command.
  document.querySelectorAll('[data-copy]').forEach(function (button) {
    button.addEventListener('click', function () {
      var target = document.getElementById(button.getAttribute('data-copy'));
      if (!target) return;
      var text = target.innerText || target.textContent || '';
      function done() {
        var old = button.textContent;
        button.textContent = 'Copied';
        window.setTimeout(function () { button.textContent = old; }, 1600);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(function () { fallbackCopy(text, done); });
      } else {
        fallbackCopy(text, done);
      }
    });
  });

  function fallbackCopy(text, done) {
    var area = document.createElement('textarea');
    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    try { document.execCommand('copy'); done(); } catch (err) { /* ignore */ }
    document.body.removeChild(area);
  }
})();
