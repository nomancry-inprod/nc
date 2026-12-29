(function () {
  // Add subtle classic [Copy] button to every code block in docs/pages
  document.querySelectorAll('.doc-content pre').forEach(function (pre) {
    if (pre.parentElement && pre.parentElement.classList.contains('pre-wrap')) return;
    var wrap = document.createElement('div');
    wrap.className = 'pre-wrap';
    pre.parentNode.insertBefore(wrap, pre);
    wrap.appendChild(pre);

    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'pre-copy-btn';
    btn.textContent = 'Copy';
    btn.setAttribute('aria-label', 'Copy code');
    btn.addEventListener('click', function () {
      var code = pre.querySelector('code');
      var text = code ? code.innerText : pre.innerText;
      navigator.clipboard.writeText(text).then(function () {
        btn.textContent = 'Copied!';
        btn.classList.add('copied');
        setTimeout(function () {
          btn.textContent = 'Copy';
          btn.classList.remove('copied');
        }, 1400);
      });
    });
    wrap.appendChild(btn);
  });

  // Back to top button inside footer
  var footer = document.querySelector('.site-footer');
  if (footer && !footer.querySelector('.back-top')) {
    var topLink = document.createElement('a');
    topLink.href = '#top';
    topLink.className = 'back-top';
    topLink.textContent = '▲ Back to top';
    topLink.addEventListener('click', function (e) {
      e.preventDefault();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    });
    var holder = document.createElement('div');
    holder.style.marginTop = '6px';
    holder.appendChild(topLink);
    footer.appendChild(holder);
  }
})();
