(function () {
  var input = document.getElementById('id_recipient_identifier');
  var list = document.getElementById('recipient-suggestions');
  var panel = document.querySelector('.compose-panel[data-suggest-url]');
  if (!input || !list) return;

  var suggestUrl = panel ? panel.getAttribute('data-suggest-url') : '/api/users/suggest/';
  var debounceMs = 220;
  var timer = null;

  function hideList() {
    list.hidden = true;
    list.innerHTML = '';
  }

  function render(items) {
    list.innerHTML = '';
    if (!items.length) {
      hideList();
      return;
    }
    items.forEach(function (item) {
      var li = document.createElement('li');
      li.className = 'autocomplete-item';
      li.textContent = item.display;
      li.setAttribute('role', 'option');
      li.addEventListener('mousedown', function (e) {
        e.preventDefault();
        input.value = item.username;
        hideList();
        input.focus();
      });
      list.appendChild(li);
    });
    list.hidden = false;
  }

  function fetchSuggestions(q) {
    if (q.length < 1) {
      hideList();
      return;
    }
    fetch(suggestUrl + '?q=' + encodeURIComponent(q), {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    })
      .then(function (r) {
        return r.json();
      })
      .then(function (data) {
        render(data.suggestions || []);
      })
      .catch(function () {
        hideList();
      });
  }

  input.addEventListener('input', function () {
    clearTimeout(timer);
    var q = input.value.trim();
    timer = setTimeout(function () {
      fetchSuggestions(q);
    }, debounceMs);
  });

  input.addEventListener('blur', function () {
    setTimeout(hideList, 180);
  });

  input.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') hideList();
  });
})();
