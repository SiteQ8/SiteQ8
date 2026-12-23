// Reads the note that a phone writes into a photo: when, with what and where it was taken. The file never leaves the browser.
// ExifTool reads far more than these three, and in far more kinds of file.
(function () {
  const ar = document.documentElement.lang === 'ar';
  const at = (id) => document.getElementById(id);
  const say = ar
    ? { time: 'الوقت', camera: 'الكاميرا', place: 'المكان', colon: ': ', comma: '، ', hour: 'الساعة ', none: 'لا أعرفه', noCamera: 'لا أعرفها', noPlace: 'لا أعرفه، وهذا أحسن جواب', yours: 'صورتك' }
    : { time: 'The time', camera: 'The camera', place: 'The place', colon: ': ', comma: ', ', hour: '', none: 'I do not know', noCamera: 'I do not know', noPlace: 'I do not know, and that is the best answer', yours: 'Your photo' };

  /* The note begins with the letters Exif and two zeros, in a JPEG as in a HEIC. Then comes a small set of tables. */
  function note(bytes) {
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
    const degrees = (row) => { const p = n32(row.at); return [0, 1, 2].reduce((sum, i) => sum + n32(p + i * 8) / (n32(p + i * 8 + 4) || 1) / 60 ** i, 0); };
    try {
      const first = table(n32(4));
      const make = text(first[0x010F]);
      const model = text(first[0x0110]);
      found.camera = model.toLowerCase().startsWith(make.toLowerCase()) ? model : `${make} ${model}`.trim();
      const more = first[0x8769] ? table(n32(first[0x8769].at)) : {};
      found.time = text(more[0x9003]) || text(first[0x0132]);
      const gps = first[0x8825] ? table(n32(first[0x8825].at)) : {};
      if (gps[2] && gps[4]) {
        const [lat, lon] = [degrees(gps[2]), degrees(gps[4])];
        if (lat || lon) found.place = `${lat.toFixed(4)} ${text(gps[1]) || 'N'}, ${lon.toFixed(4)} ${text(gps[3]) || 'E'}`;
      }
    } catch (e) { /* a note that breaks off says what it said until there */ }
    return found;
  }

  function day(time) {
    const m = /^(\d{4}):(\d\d):(\d\d) (\d\d):(\d\d)/.exec(time || '');
    if (!m) return null;
    const part = {};
    for (const p of new Intl.DateTimeFormat(ar ? 'ar-KW-u-ca-gregory-nu-latn' : 'en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' }).formatToParts(Date.UTC(+m[1], m[2] - 1, +m[3]))) part[p.type] = p.value;
    return [`${part.weekday} ${part.day} ${part.month} ${part.year}`, `${m[4]}:${m[5]}`];
  }
  const value = (x) => Object.assign(document.createElement('bdi'), { dir: 'ltr', textContent: x });
  function line(name, ...rest) { const li = document.createElement('li'); li.append(name + say.colon, ...rest, '.'); return li; }

  function show(found) {
    const when = day(found.time);
    at('note').replaceChildren(
      when ? line(say.time, when[0], say.comma + say.hour, value(when[1])) : line(say.time, say.none),
      found.camera ? line(say.camera, value(found.camera)) : line(say.camera, say.noCamera),
      found.place ? line(say.place, value(found.place)) : line(say.place, say.noPlace),
    );
  }

  const shot = at('shot');
  const cat = { src: shot.src, alt: shot.alt };
  function frame(src, alt, name) { shot.hidden = !src; if (src) shot.src = src; shot.alt = alt; at('file').hidden = !!src; at('file').textContent = name || ''; }
  function mine(yes) { at('mine').hidden = yes; at('again').hidden = !yes; }   // the words about the cat's own photo go with it

  at('own').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    show(note(new Uint8Array(await file.arrayBuffer())));
    mine(true);
    if (/^image\/(jpeg|png|webp|gif)$/.test(file.type) && file.size < 25e6) {
      const reader = new FileReader();
      reader.onload = () => frame(reader.result, say.yours);
      reader.readAsDataURL(file);
    } else frame('', say.yours, file.name);
  });
  at('again').addEventListener('click', async () => {
    show(note(new Uint8Array(await (await fetch(cat.src)).arrayBuffer())));
    mine(false); at('own').value = ''; frame(cat.src, cat.alt);
  });
}());
