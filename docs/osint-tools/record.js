// Reads the record that a phone or a camera writes into a photograph and fills the table with it. The file never leaves the browser.
// ExifTool reads far more than these fields, and in far more kinds of file.
(function () {
  const ar = document.documentElement.lang === 'ar';
  const at = (id) => document.getElementById(id);
  const cells = [...document.querySelectorAll('[data-f]')];

  /* The record begins with the letters Exif and two zeros, in a JPEG as in a HEIC. Then comes a small set of tables. */
  function read(bytes) {
    let start = -1;
    for (let i = 0; i < bytes.length - 14 && start < 0; i++) {
      if (bytes[i] === 69 && bytes[i + 1] === 120 && bytes[i + 2] === 105 && bytes[i + 3] === 102 && bytes[i + 4] === 0 && bytes[i + 5] === 0
        && bytes[i + 6] === bytes[i + 7] && (bytes[i + 6] === 73 || bytes[i + 6] === 77)) start = i + 6;
    }
    const found = {};
    if (start < 0) return found;
    const view = new DataView(bytes.buffer, bytes.byteOffset + start);
    const little = bytes[start] === 73;
    const n16 = (p) => view.getUint16(p, little);
    const n32 = (p) => view.getUint32(p, little);
    const table = (p) => {
      const rows = {};
      for (let i = 0, n = n16(p); i < n; i++) { const row = p + 2 + i * 12; rows[n16(row)] = { count: n32(row + 4), at: row + 8 }; }
      return rows;
    };
    const text = (row) => {
      if (!row) return '';
      const p = row.count > 4 ? n32(row.at) : row.at;
      return new TextDecoder().decode(new Uint8Array(view.buffer, view.byteOffset + p, row.count)).split('\0')[0].trim();
    };
    const ratio = (p) => n32(p) / (n32(p + 4) || 1);
    const degrees = (row) => { const p = n32(row.at); return ratio(p) + ratio(p + 8) / 60 + ratio(p + 16) / 3600; };
    try {
      const first = table(n32(4));
      const make = text(first[0x010F]);
      const model = text(first[0x0110]);
      found.camera = model.toLowerCase().startsWith(make.toLowerCase()) ? model : `${make} ${model}`.trim();
      found.software = text(first[0x0131]);
      const more = first[0x8769] ? table(n32(first[0x8769].at)) : {};
      found.time = text(more[0x9003]) || text(first[0x0132]);
      found.offset = text(more[0x9011]);
      const gps = first[0x8825] ? table(n32(first[0x8825].at)) : {};
      if (gps[2] && gps[4]) {
        const [lat, lon] = [degrees(gps[2]), degrees(gps[4])];
        if (lat || lon) found.place = `${lat.toFixed(4)} ${text(gps[1]) || 'N'}, ${lon.toFixed(4)} ${text(gps[3]) || 'E'}`;
      }
      if (gps[17]) found.direction = `${Math.round(ratio(n32(gps[17].at)))}°`;
    } catch (e) { /* a record that breaks off says what it said until there */ }
    return found;
  }

  function show(found) {
    for (const c of cells) {
      const v = found[c.dataset.f];
      c.textContent = v || (ar ? 'ليس في الملف' : 'Not in the file');
      c.classList.toggle('none', !v);
      if (v) c.dir = 'ltr'; else c.removeAttribute('dir');
    }
  }

  const shot = at('shot');
  const first = { src: shot.src, alt: shot.alt };
  function mine(yes) { at('made').hidden = yes; at('again').hidden = !yes; }

  at('own').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    show(read(new Uint8Array(await file.arrayBuffer())));
    mine(true);
    at('said').textContent = file.name;
    shot.alt = ar ? 'صورتك' : 'Your photograph';
    if (/^image\/(jpeg|png|webp|gif)$/.test(file.type) && file.size < 25e6) {
      const reader = new FileReader();
      reader.onload = () => { shot.src = reader.result; };
      reader.readAsDataURL(file);
    } else shot.removeAttribute('src');
  });
  at('again').addEventListener('click', async () => {
    show(read(new Uint8Array(await (await fetch(first.src)).arrayBuffer())));
    mine(false); at('own').value = ''; at('said').textContent = ''; shot.src = first.src; shot.alt = first.alt;
  });
}());
