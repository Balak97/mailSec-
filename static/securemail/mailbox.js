(function () {
  var root = document.getElementById('mailbox-root');
  if (!root || !root.dataset.mailboxPoll) return;

  var box = root.dataset.mailboxPoll;
  var selectedId = root.dataset.selectedId || '';
  var listEl = document.getElementById('mail-list-items');
  var scrollEl = document.getElementById('mail-list-scroll');
  var pollUrl = root.dataset.pollUrl || '/api/mailbox/list/';
  var intervalMs = 3500;

  function saveScroll() {
    if (!scrollEl) return 0;
    return scrollEl.scrollTop;
  }

  function restoreScroll(y) {
    if (scrollEl && typeof y === 'number') scrollEl.scrollTop = y;
  }

  function updateBadge(count) {
    var badge = document.getElementById('inbox-unread-badge');
    if (!badge || box !== 'inbox') return;
    if (count > 0) {
      badge.textContent = String(count);
      badge.hidden = false;
    } else {
      badge.textContent = '';
      badge.hidden = true;
    }
  }

  function poll() {
    var y = saveScroll();
    var url = pollUrl + '?box=' + encodeURIComponent(box);
    if (selectedId) url += '&selected=' + encodeURIComponent(selectedId);

    fetch(url, {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    })
      .then(function (r) {
        if (!r.ok) throw new Error('poll failed');
        return r.json();
      })
      .then(function (data) {
        if (data.html && listEl) listEl.innerHTML = data.html;
        if (typeof data.unread_count === 'number') updateBadge(data.unread_count);
        restoreScroll(y);
      })
      .catch(function () {});
  }

  setInterval(poll, intervalMs);
})();
