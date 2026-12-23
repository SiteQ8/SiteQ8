// Puts the chosen tool at the edge of the pool: its three tries on the steps and its three rules on the sign.
// The address keeps the choice, so cybersec-toolkit/#wireshark opens at Wireshark.
(function () {
  const all = TOOLS[document.documentElement.lang] || TOOLS.en;
  const at = (id) => document.getElementById(id);
  const names = document.querySelectorAll('[data-t]');
  const steps = document.querySelectorAll('#tries p');
  const rules = document.querySelectorAll('#rules li');
  const calm = matchMedia('(prefers-reduced-motion: reduce)');

  function show(id) {
    const tool = all[id];
    at('name').textContent = tool.n;
    at('what').textContent = tool.w;
    tool.t.forEach((x, i) => { steps[i].textContent = x; });
    tool.r.forEach((x, i) => { rules[i].textContent = x; });
    at('links').replaceChildren(...tool.l.flatMap(([text, href]) => [Object.assign(document.createElement('a'), { textContent: text, href }), ' ']));
    at('note').textContent = tool.o;
    at('note').hidden = !tool.o;
    for (const b of names) { if (b.dataset.t === id) b.setAttribute('aria-pressed', 'true'); else b.removeAttribute('aria-pressed'); }
  }

  for (const b of names) {
    b.addEventListener('click', () => {
      show(b.dataset.t);
      history.replaceState(null, '', `#${b.dataset.t}`);
      const pool = at('pool');
      if (pool.getBoundingClientRect().top > innerHeight * 0.5) pool.scrollIntoView({ behavior: calm.matches ? 'auto' : 'smooth', block: 'start' });
    });
  }
  const asked = location.hash.slice(1);
  if (all[asked]) { show(asked); at('pool').scrollIntoView({ block: 'start' }); }
}());
