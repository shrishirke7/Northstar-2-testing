/* Northstar Self-Hosted VT100 / xterm-256color Terminal Emulator (Zero External Dependencies)
 * Handles full 2D character cell grid, Backspace (\x08), CR/LF, CSI erase/cursor/scroll,
 * 16/256/truecolor SGR, DEC Alternate Screen (?1049h/l for vim/nano/htop), OSC stripping,
 * hidden textarea focus, ordered key/paste capture, and auto-fit cols x rows.
 */
(function (global) {
  'use strict';

  const ANSI16 = [
    '#1e293b', '#f87171', '#34d399', '#fbbf24', '#60a5fa', '#c084fc', '#22d3ee', '#e2e8f0',
    '#64748b', '#fca5a5', '#6ee7b7', '#fde68a', '#93c5fd', '#d8b4fe', '#67e8f9', '#ffffff'
  ];

  function color256(n) {
    n = n & 255;
    if (n < 16) return ANSI16[n];
    if (n >= 232) {
      const v = 8 + (n - 232) * 10;
      return `rgb(${v},${v},${v})`;
    }
    const idx = n - 16;
    const steps = [0, 95, 135, 175, 215, 255];
    const r = steps[Math.floor(idx / 36) % 6];
    const g = steps[Math.floor(idx / 6) % 6];
    const b = steps[idx % 6];
    return `rgb(${r},${g},${b})`;
  }

  function escHtml(s) {
    return s.replace(/[&<>"]/g, (ch) => (
      ch === '&' ? '&amp;' : ch === '<' ? '&lt;' : ch === '>' ? '&gt;' : '&quot;'
    ));
  }

  function defaultAttr() {
    return { fg: '', bg: '', bold: false, dim: false, italic: false, ul: false, inv: false, strike: false };
  }

  function cloneAttr(a) {
    return { fg: a.fg, bg: a.bg, bold: a.bold, dim: a.dim, italic: a.italic, ul: a.ul, inv: a.inv, strike: a.strike };
  }

  function sameAttr(a, b) {
    return a.fg === b.fg && a.bg === b.bg && a.bold === b.bold && a.dim === b.dim &&
      a.italic === b.italic && a.ul === b.ul && a.inv === b.inv && a.strike === b.strike;
  }

  function attrToStyle(a) {
    let fg = a.inv ? (a.bg || '#070b10') : a.fg;
    let bg = a.inv ? (a.fg || '#d7e3f0') : a.bg;
    let st = '';
    if (fg) st += 'color:' + fg + ';';
    if (bg) st += 'background:' + bg + ';';
    if (a.bold) st += 'font-weight:700;';
    if (a.dim) st += 'opacity:.72;';
    if (a.italic) st += 'font-style:italic;';
    if (a.ul && a.strike) st += 'text-decoration:underline line-through;';
    else if (a.ul) st += 'text-decoration:underline;';
    else if (a.strike) st += 'text-decoration:line-through;';
    return st;
  }

  function blankCell(attr) {
    return { ch: ' ', a: attr ? cloneAttr(attr) : defaultAttr() };
  }

  function makeRow(cols, attr) {
    const r = new Array(cols);
    for (let i = 0; i < cols; i++) r[i] = blankCell(attr);
    return r;
  }

  function rowToHtml(row, cursorCol) {
    let lastNonEmpty = row.length - 1;
    while (lastNonEmpty >= 0 && row[lastNonEmpty].ch === ' ' && !row[lastNonEmpty].a.bg && !row[lastNonEmpty].a.inv && !row[lastNonEmpty].a.ul && lastNonEmpty !== cursorCol) {
      lastNonEmpty--;
    }
    const end = Math.max(lastNonEmpty, cursorCol);
    if (end < 0) return ' ';
    let html = '';
    let i = 0;
    while (i <= end) {
      const cell = row[i] || blankCell();
      if (i === cursorCol) {
        const ch = cell.ch === ' ' ? '&nbsp;' : escHtml(cell.ch);
        html += '<span class="vt-cur">' + ch + '</span>';
        i++;
        continue;
      }
      const a = cell.a;
      let run = cell.ch;
      let j = i + 1;
      while (j <= end && j !== cursorCol && sameAttr((row[j] || blankCell()).a, a)) {
        run += (row[j] || blankCell()).ch;
        j++;
      }
      const st = attrToStyle(a);
      html += st ? ('<span style="' + st + '">' + escHtml(run) + '</span>') : escHtml(run);
      i = j;
    }
    return html || ' ';
  }

  class VT100Terminal {
    constructor(opts) {
      opts = opts || {};
      this.cols = Math.max(40, Math.min(260, opts.cols || 110));
      this.rows = Math.max(12, Math.min(100, opts.rows || 32));
      this.maxScrollback = opts.maxScrollback || 2500;
      this.onData = typeof opts.onData === 'function' ? opts.onData : function () {};
      this.onResize = typeof opts.onResize === 'function' ? opts.onResize : function () {};
      this.onTitle = typeof opts.onTitle === 'function' ? opts.onTitle : function () {};

      this._resetState();
      this.container = null;
      this.viewportEl = null;
      this.scrollbackEl = null;
      this.screenEl = null;
      this.imeEl = null;
      this._dirty = true;
      this._rafId = 0;
      this._scrollbackRenderedCount = 0;
      this._pinnedBottom = true;
    }

    _resetState() {
      this.grid = [];
      for (let r = 0; r < this.rows; r++) this.grid.push(makeRow(this.cols));
      this.scrollback = [];
      this.altGrid = null;
      this.isAlt = false;
      this.cx = 0;
      this.cy = 0;
      this.wrapPending = false;
      this.scrollTop = 0;
      this.scrollBottom = this.rows - 1;
      this.attr = defaultAttr();
      this.saved = { cx: 0, cy: 0, attr: defaultAttr() };
      this.cursorVisible = true;
      this.appCursorKeys = false;
      this.bracketedPaste = false;
      this.parseState = 0; // 0=NORMAL, 1=ESC, 2=CSI, 3=OSC, 4=ESC_CHARSET, 5=OSC_ESC
      this.csiBuf = '';
      this.oscBuf = '';
    }

    mount(container) {
      this.container = container;
      container.innerHTML = '';
      container.classList.add('vt-root');

      const vp = document.createElement('div');
      vp.className = 'vt-viewport';
      const sb = document.createElement('div');
      sb.className = 'vt-scrollback';
      const sc = document.createElement('div');
      sc.className = 'vt-screen';
      vp.appendChild(sb);
      vp.appendChild(sc);

      const ime = document.createElement('textarea');
      ime.className = 'vt-ime';
      ime.setAttribute('autocapitalize', 'off');
      ime.setAttribute('autocomplete', 'off');
      ime.setAttribute('autocorrect', 'off');
      ime.setAttribute('spellcheck', 'false');
      ime.setAttribute('aria-label', 'SSH Terminal Input');

      container.appendChild(vp);
      container.appendChild(ime);
      this.viewportEl = vp;
      this.scrollbackEl = sb;
      this.screenEl = sc;
      this.imeEl = ime;
      this._scrollbackRenderedCount = 0;

      vp.addEventListener('scroll', () => {
        this._pinnedBottom = (vp.scrollHeight - vp.scrollTop - vp.clientHeight) < 28;
      });

      vp.addEventListener('mousedown', () => {
        // Keep focus on hidden textarea unless the user is selecting text
        setTimeout(() => {
          const sel = global.getSelection && global.getSelection();
          if (!sel || sel.isCollapsed) this.focus();
        }, 0);
      });

      vp.addEventListener('click', () => {
        const sel = global.getSelection && global.getSelection();
        if (!sel || sel.isCollapsed) this.focus();
      });

      ime.addEventListener('keydown', (e) => this._handleKeyDown(e));
      ime.addEventListener('input', () => {
        const val = ime.value;
        if (val) {
          ime.value = '';
          this.onData(val);
        }
      });
      ime.addEventListener('paste', (e) => {
        const txt = (e.clipboardData || global.clipboardData)?.getData('text');
        if (txt) {
          e.preventDefault();
          const norm = txt.replace(/\r?\n/g, '\r');
          this.onData(this.bracketedPaste ? ('\x1b[200~' + norm + '\x1b[201~') : norm);
        }
      });

      this.fit();
      this._scheduleRender(true);
    }

    focus() {
      if (this.imeEl) {
        try { this.imeEl.focus({ preventScroll: true }); } catch (_) { this.imeEl.focus(); }
      }
    }

    fit() {
      if (!this.viewportEl) return { cols: this.cols, rows: this.rows };
      const probe = document.createElement('span');
      probe.style.cssText = 'position:absolute;visibility:hidden;white-space:pre;font:inherit;line-height:inherit;padding:0;margin:0;';
      probe.textContent = 'MMMMMMMMMM';
      this.viewportEl.appendChild(probe);
      const rect = probe.getBoundingClientRect();
      this.viewportEl.removeChild(probe);
      const cw = (rect.width / 10) || 7.8;
      const ch = rect.height || 18;
      const style = global.getComputedStyle(this.viewportEl);
      const padX = (parseFloat(style.paddingLeft) || 0) + (parseFloat(style.paddingRight) || 0);
      const padY = (parseFloat(style.paddingTop) || 0) + (parseFloat(style.paddingBottom) || 0);
      const availW = Math.max(240, this.viewportEl.clientWidth - padX - 14);
      const availH = Math.max(120, this.viewportEl.clientHeight - padY - 4);
      const newCols = Math.max(40, Math.min(240, Math.floor(availW / cw)));
      const newRows = Math.max(12, Math.min(90, Math.floor(availH / ch)));
      if (newCols !== this.cols || newRows !== this.rows) {
        this.resize(newCols, newRows);
        this.onResize(newCols, newRows);
      }
      return { cols: this.cols, rows: this.rows };
    }

    resize(newCols, newRows) {
      newCols = Math.max(40, Math.min(260, newCols | 0));
      newRows = Math.max(12, Math.min(100, newRows | 0));
      const resizeGrid = (g) => {
        const out = [];
        for (let r = 0; r < newRows; r++) {
          const old = g[r] || [];
          const row = makeRow(newCols);
          const n = Math.min(old.length, newCols);
          for (let c = 0; c < n; c++) row[c] = old[c];
          out.push(row);
        }
        return out;
      };
      this.grid = resizeGrid(this.grid);
      if (this.altGrid) this.altGrid = resizeGrid(this.altGrid);
      this.cols = newCols;
      this.rows = newRows;
      this.scrollTop = 0;
      this.scrollBottom = newRows - 1;
      this.cx = Math.min(this.cx, newCols - 1);
      this.cy = Math.min(this.cy, newRows - 1);
      this.wrapPending = false;
      this._scheduleRender();
    }

    clear() {
      this.scrollback = [];
      this._scrollbackRenderedCount = 0;
      if (this.scrollbackEl) this.scrollbackEl.innerHTML = '';
      for (let r = 0; r < this.rows; r++) this.grid[r] = makeRow(this.cols);
      this.cx = 0;
      this.cy = 0;
      this.wrapPending = false;
      this._scheduleRender(true);
    }

    write(data) {
      if (!data) return;
      const str = String(data);
      for (let i = 0; i < str.length; i++) {
        const code = str.charCodeAt(i);
        const ch = str[i];

        if (this.parseState === 0) {
          if (code === 0x1b) {
            this.parseState = 1;
          } else if (code === 0x0d) { // CR
            this.cx = 0;
            this.wrapPending = false;
          } else if (code === 0x0a || code === 0x0b || code === 0x0c) { // LF/VT/FF
            this._lineFeed();
          } else if (code === 0x08) { // BS (Backspace!)
            if (this.wrapPending) {
              this.wrapPending = false;
            } else if (this.cx > 0) {
              this.cx--;
            }
          } else if (code === 0x09) { // TAB
            this.wrapPending = false;
            this.cx = Math.min(this.cols - 1, (Math.floor(this.cx / 8) + 1) * 8);
          } else if (code === 0x07 || code < 0x20 || code === 0x7f) {
            // Swallow BEL and all non-printable C0/DEL control bytes so tofu boxes NEVER render
          } else {
            this._putChar(ch);
          }
        } else if (this.parseState === 1) { // ESC
          if (ch === '[') {
            this.parseState = 2;
            this.csiBuf = '';
          } else if (ch === ']') {
            this.parseState = 3;
            this.oscBuf = '';
          } else if (ch === '(' || ch === ')' || ch === '*' || ch === '+' || ch === '#') {
            this.parseState = 4; // skip 1 charset/DEC byte
          } else if (ch === '7') {
            this.saved = { cx: this.cx, cy: this.cy, attr: cloneAttr(this.attr) };
            this.parseState = 0;
          } else if (ch === '8') {
            this.cx = Math.min(this.cols - 1, this.saved.cx);
            this.cy = Math.min(this.rows - 1, this.saved.cy);
            this.attr = cloneAttr(this.saved.attr);
            this.wrapPending = false;
            this.parseState = 0;
          } else if (ch === 'M') { // Reverse Index
            if (this.cy === this.scrollTop) this._scrollDown(this.scrollTop, this.scrollBottom, 1);
            else if (this.cy > 0) this.cy--;
            this.wrapPending = false;
            this.parseState = 0;
          } else if (ch === 'D') { // Index
            this._lineFeed();
            this.parseState = 0;
          } else if (ch === 'E') { // Next Line
            this.cx = 0;
            this._lineFeed();
            this.parseState = 0;
          } else if (ch === 'c') { // Full Reset
            this._resetState();
            this._scrollbackRenderedCount = 0;
            if (this.scrollbackEl) this.scrollbackEl.innerHTML = '';
          } else {
            // ESC =, ESC >, etc.
            this.parseState = 0;
          }
        } else if (this.parseState === 2) { // CSI
          if (code >= 0x40 && code <= 0x7e) {
            this._execCsi(this.csiBuf, ch);
            this.csiBuf = '';
            this.parseState = 0;
          } else if (code === 0x1b) {
            this.parseState = 1;
          } else if (code === 0x08) {
            if (this.cx > 0) this.cx--;
          } else if (this.csiBuf.length < 64) {
            this.csiBuf += ch;
          }
        } else if (this.parseState === 3) { // OSC
          if (code === 0x07) {
            this._execOsc(this.oscBuf);
            this.oscBuf = '';
            this.parseState = 0;
          } else if (code === 0x1b) {
            this.parseState = 5;
          } else if (this.oscBuf.length < 512) {
            this.oscBuf += ch;
          }
        } else if (this.parseState === 5) { // OSC ESC
          if (ch === '\\') {
            this._execOsc(this.oscBuf);
            this.oscBuf = '';
            this.parseState = 0;
          } else {
            this.parseState = 0;
          }
        } else if (this.parseState === 4) { // ESC charset byte
          this.parseState = 0;
        }
      }
      this._scheduleRender();
    }

    _putChar(ch) {
      if (this.wrapPending) {
        this.wrapPending = false;
        this.cx = 0;
        this._lineFeed();
      }
      const row = this.grid[this.cy];
      if (row && this.cx < this.cols) {
        row[this.cx] = { ch, a: cloneAttr(this.attr) };
      }
      if (this.cx >= this.cols - 1) {
        this.wrapPending = true;
      } else {
        this.cx++;
      }
    }

    _lineFeed() {
      this.wrapPending = false;
      if (this.cy === this.scrollBottom) {
        this._scrollUp(this.scrollTop, this.scrollBottom, 1);
      } else if (this.cy < this.rows - 1) {
        this.cy++;
      }
    }

    _scrollUp(top, bottom, count) {
      count = Math.max(1, Math.min(bottom - top + 1, count | 0));
      for (let i = 0; i < count; i++) {
        const removed = this.grid.splice(top, 1)[0];
        if (!this.isAlt && top === 0 && bottom === this.rows - 1 && removed) {
          this.scrollback.push(rowToHtml(removed, -1));
          if (this.scrollback.length > this.maxScrollback) {
            const drop = this.scrollback.length - this.maxScrollback;
            this.scrollback.splice(0, drop);
            this._scrollbackRenderedCount = Math.max(0, this._scrollbackRenderedCount - drop);
            if (this.scrollbackEl) {
              for (let k = 0; k < drop && this.scrollbackEl.firstChild; k++) {
                this.scrollbackEl.removeChild(this.scrollbackEl.firstChild);
              }
            }
          }
        }
        this.grid.splice(bottom, 0, makeRow(this.cols, this.attr.bg ? { ...defaultAttr(), bg: this.attr.bg } : null));
      }
    }

    _scrollDown(top, bottom, count) {
      count = Math.max(1, Math.min(bottom - top + 1, count | 0));
      for (let i = 0; i < count; i++) {
        this.grid.splice(bottom, 1);
        this.grid.splice(top, 0, makeRow(this.cols));
      }
    }

    _execOsc(buf) {
      const idx = buf.indexOf(';');
      if (idx > 0) {
        const code = buf.slice(0, idx);
        if (code === '0' || code === '2') {
          this.onTitle(buf.slice(idx + 1));
        }
      }
    }

    _execCsi(raw, cmd) {
      const priv = raw.startsWith('?') ? '?' : (raw.startsWith('>') ? '>' : '');
      const clean = priv ? raw.slice(1) : raw;
      const params = clean === '' ? [] : clean.split(';').map((x) => {
        const n = parseInt(x, 10);
        return isNaN(n) ? 0 : n;
      });
      const p1 = (def) => (params.length > 0 && params[0] > 0 ? params[0] : def);
      const p2 = (def) => (params.length > 1 && params[1] > 0 ? params[1] : def);

      if (priv === '?') {
        if (cmd === 'h' || cmd === 'l') {
          const on = cmd === 'h';
          for (const m of params) {
            if (m === 1) this.appCursorKeys = on;
            else if (m === 25) this.cursorVisible = on;
            else if (m === 2004) this.bracketedPaste = on;
            else if (m === 1049 || m === 1047 || m === 47) this._setAltScreen(on, m === 1049);
          }
        }
        return;
      }
      if (priv === '>') return;

      switch (cmd) {
        case 'A': this.cy = Math.max(this.scrollTop, this.cy - p1(1)); this.wrapPending = false; break;
        case 'B': this.cy = Math.min(this.scrollBottom, this.cy + p1(1)); this.wrapPending = false; break;
        case 'C': this.cx = Math.min(this.cols - 1, this.cx + p1(1)); this.wrapPending = false; break;
        case 'D': this.cx = Math.max(0, this.cx - p1(1)); this.wrapPending = false; break;
        case 'E': this.cy = Math.min(this.rows - 1, this.cy + p1(1)); this.cx = 0; this.wrapPending = false; break;
        case 'F': this.cy = Math.max(0, this.cy - p1(1)); this.cx = 0; this.wrapPending = false; break;
        case 'G':
        case '`': this.cx = Math.max(0, Math.min(this.cols - 1, p1(1) - 1)); this.wrapPending = false; break;
        case 'd': this.cy = Math.max(0, Math.min(this.rows - 1, p1(1) - 1)); this.wrapPending = false; break;
        case 'H':
        case 'f':
          this.cy = Math.max(0, Math.min(this.rows - 1, p1(1) - 1));
          this.cx = Math.max(0, Math.min(this.cols - 1, p2(1) - 1));
          this.wrapPending = false;
          break;
        case 'J': {
          const mode = params[0] || 0;
          const fill = this.attr.bg ? { ...defaultAttr(), bg: this.attr.bg } : null;
          if (mode === 0) {
            for (let c = this.cx; c < this.cols; c++) this.grid[this.cy][c] = blankCell(fill);
            for (let r = this.cy + 1; r < this.rows; r++) this.grid[r] = makeRow(this.cols, fill);
          } else if (mode === 1) {
            for (let r = 0; r < this.cy; r++) this.grid[r] = makeRow(this.cols, fill);
            for (let c = 0; c <= this.cx; c++) this.grid[this.cy][c] = blankCell(fill);
          } else if (mode === 2 || mode === 3) {
            for (let r = 0; r < this.rows; r++) this.grid[r] = makeRow(this.cols, fill);
            if (mode === 3) {
              this.scrollback = [];
              this._scrollbackRenderedCount = 0;
              if (this.scrollbackEl) this.scrollbackEl.innerHTML = '';
            }
          }
          break;
        }
        case 'K': {
          const mode = params[0] || 0;
          const fill = this.attr.bg ? { ...defaultAttr(), bg: this.attr.bg } : null;
          const row = this.grid[this.cy];
          if (mode === 0) {
            for (let c = this.cx; c < this.cols; c++) row[c] = blankCell(fill);
          } else if (mode === 1) {
            for (let c = 0; c <= this.cx; c++) row[c] = blankCell(fill);
          } else if (mode === 2) {
            this.grid[this.cy] = makeRow(this.cols, fill);
          }
          break;
        }
        case 'P': { // Delete Chars (DCH)
          const n = Math.min(this.cols - this.cx, p1(1));
          const row = this.grid[this.cy];
          row.splice(this.cx, n);
          for (let i = 0; i < n; i++) row.push(blankCell());
          break;
        }
        case '@': { // Insert Blank Chars (ICH)
          const n = Math.min(this.cols - this.cx, p1(1));
          const row = this.grid[this.cy];
          for (let i = 0; i < n; i++) row.splice(this.cx, 0, blankCell());
          row.length = this.cols;
          break;
        }
        case 'X': { // Erase Chars (ECH)
          const n = Math.min(this.cols - this.cx, p1(1));
          const row = this.grid[this.cy];
          for (let i = 0; i < n; i++) row[this.cx + i] = blankCell();
          break;
        }
        case 'L': // Insert Lines
          if (this.cy >= this.scrollTop && this.cy <= this.scrollBottom) {
            this._scrollDown(this.cy, this.scrollBottom, p1(1));
          }
          break;
        case 'M': // Delete Lines
          if (this.cy >= this.scrollTop && this.cy <= this.scrollBottom) {
            this._scrollUp(this.cy, this.scrollBottom, p1(1));
          }
          break;
        case 'S': this._scrollUp(this.scrollTop, this.scrollBottom, p1(1)); break;
        case 'T': this._scrollDown(this.scrollTop, this.scrollBottom, p1(1)); break;
        case 'r': {
          const top = Math.max(0, p1(1) - 1);
          const bot = Math.min(this.rows - 1, p2(this.rows) - 1);
          if (top < bot) {
            this.scrollTop = top;
            this.scrollBottom = bot;
            this.cx = 0;
            this.cy = 0;
            this.wrapPending = false;
          }
          break;
        }
        case 's': this.saved = { cx: this.cx, cy: this.cy, attr: cloneAttr(this.attr) }; break;
        case 'u':
          this.cx = Math.min(this.cols - 1, this.saved.cx);
          this.cy = Math.min(this.rows - 1, this.saved.cy);
          this.attr = cloneAttr(this.saved.attr);
          break;
        case 'n':
          if (params[0] === 6) this.onData(`\x1b[${this.cy + 1};${this.cx + 1}R`);
          break;
        case 'm':
          this._execSgr(params.length ? params : [0]);
          break;
      }
    }

    _setAltScreen(on, saveCursor) {
      if (on && !this.isAlt) {
        if (saveCursor) this.saved = { cx: this.cx, cy: this.cy, attr: cloneAttr(this.attr) };
        this.altGrid = this.grid;
        this.grid = [];
        for (let r = 0; r < this.rows; r++) this.grid.push(makeRow(this.cols));
        this.isAlt = true;
        this.cx = 0;
        this.cy = 0;
        this.scrollTop = 0;
        this.scrollBottom = this.rows - 1;
        if (this.scrollbackEl) this.scrollbackEl.style.display = 'none';
      } else if (!on && this.isAlt) {
        if (this.altGrid) this.grid = this.altGrid;
        this.altGrid = null;
        this.isAlt = false;
        if (saveCursor) {
          this.cx = Math.min(this.cols - 1, this.saved.cx);
          this.cy = Math.min(this.rows - 1, this.saved.cy);
          this.attr = cloneAttr(this.saved.attr);
        }
        this.scrollTop = 0;
        this.scrollBottom = this.rows - 1;
        if (this.scrollbackEl) this.scrollbackEl.style.display = '';
      }
    }

    _execSgr(codes) {
      for (let i = 0; i < codes.length; i++) {
        const c = codes[i];
        if (c === 0) this.attr = defaultAttr();
        else if (c === 1) this.attr.bold = true;
        else if (c === 2) this.attr.dim = true;
        else if (c === 3) this.attr.italic = true;
        else if (c === 4) this.attr.ul = true;
        else if (c === 7) this.attr.inv = true;
        else if (c === 9) this.attr.strike = true;
        else if (c === 21 || c === 22) { this.attr.bold = false; this.attr.dim = false; }
        else if (c === 23) this.attr.italic = false;
        else if (c === 24) this.attr.ul = false;
        else if (c === 27) this.attr.inv = false;
        else if (c === 29) this.attr.strike = false;
        else if (c >= 30 && c <= 37) this.attr.fg = ANSI16[c - 30];
        else if (c === 39) this.attr.fg = '';
        else if (c >= 40 && c <= 47) this.attr.bg = ANSI16[c - 40];
        else if (c === 49) this.attr.bg = '';
        else if (c >= 90 && c <= 97) this.attr.fg = ANSI16[c - 90 + 8];
        else if (c >= 100 && c <= 107) this.attr.bg = ANSI16[c - 100 + 8];
        else if ((c === 38 || c === 48) && i + 1 < codes.length) {
          const isFg = c === 38;
          const mode = codes[i + 1];
          if (mode === 5 && i + 2 < codes.length) {
            const col = color256(codes[i + 2]);
            if (isFg) this.attr.fg = col; else this.attr.bg = col;
            i += 2;
          } else if (mode === 2 && i + 4 < codes.length) {
            const col = `rgb(${codes[i + 2] & 255},${codes[i + 3] & 255},${codes[i + 4] & 255})`;
            if (isFg) this.attr.fg = col; else this.attr.bg = col;
            i += 4;
          }
        }
      }
    }

    _handleKeyDown(e) {
      // Allow browser copy shortcut Ctrl+Shift+C or Ctrl+C when user has selected text
      if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'c') return;
      if (e.ctrlKey && !e.shiftKey && e.key.toLowerCase() === 'c') {
        const sel = global.getSelection && global.getSelection();
        if (sel && !sel.isCollapsed && sel.toString()) return;
      }
      // Allow Ctrl+Shift+V / Ctrl+V to hit paste event
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'v') return;

      if (e.ctrlKey && !e.altKey && !e.metaKey && e.key.length === 1) {
        const up = e.key.toUpperCase();
        const cc = up.charCodeAt(0) - 64;
        if (cc >= 1 && cc <= 26) {
          e.preventDefault();
          this.onData(String.fromCharCode(cc));
          return;
        }
        if (e.key === ' ') { e.preventDefault(); this.onData('\x00'); return; }
        if (e.key === '[') { e.preventDefault(); this.onData('\x1b'); return; }
        if (e.key === '\\') { e.preventDefault(); this.onData('\x1c'); return; }
        if (e.key === ']') { e.preventDefault(); this.onData('\x1d'); return; }
      }

      const pfx = this.appCursorKeys ? '\x1bO' : '\x1b[';
      const special = {
        Enter: '\r',
        Backspace: '\x7f',
        Tab: '\t',
        Escape: '\x1b',
        ArrowUp: pfx + 'A',
        ArrowDown: pfx + 'B',
        ArrowRight: pfx + 'C',
        ArrowLeft: pfx + 'D',
        Home: '\x1b[H',
        End: '\x1b[F',
        Insert: '\x1b[2~',
        Delete: '\x1b[3~',
        PageUp: '\x1b[5~',
        PageDown: '\x1b[6~',
        F1: '\x1bOP', F2: '\x1bOQ', F3: '\x1bOR', F4: '\x1bOS',
        F5: '\x1b[15~', F6: '\x1b[17~', F7: '\x1b[18~', F8: '\x1b[19~',
        F9: '\x1b[20~', F10: '\x1b[21~', F11: '\x1b[23~', F12: '\x1b[24~'
      };
      if (special[e.key]) {
        e.preventDefault();
        this.onData(special[e.key]);
        return;
      }
      if (e.altKey && !e.ctrlKey && !e.metaKey && e.key.length === 1) {
        e.preventDefault();
        this.onData('\x1b' + e.key);
        return;
      }
      if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        this.onData(e.key);
      }
    }

    _scheduleRender(immediate) {
      this._dirty = true;
      if (immediate) {
        if (this._rafId) { cancelAnimationFrame(this._rafId); this._rafId = 0; }
        this.renderNow();
        return;
      }
      if (!this._rafId) {
        this._rafId = requestAnimationFrame(() => {
          this._rafId = 0;
          this.renderNow();
        });
      }
    }

    renderNow() {
      if (!this._dirty || !this.screenEl) return;
      this._dirty = false;

      if (!this.isAlt && this.scrollbackEl && this.scrollback.length > this._scrollbackRenderedCount) {
        const frag = document.createDocumentFragment();
        for (let i = this._scrollbackRenderedCount; i < this.scrollback.length; i++) {
          const div = document.createElement('div');
          div.className = 'vt-line';
          div.innerHTML = this.scrollback[i];
          frag.appendChild(div);
        }
        this.scrollbackEl.appendChild(frag);
        this._scrollbackRenderedCount = this.scrollback.length;
      }

      // Trim trailing empty lines only in normal screen mode below cursor
      let maxRow = this.isAlt ? (this.rows - 1) : this.cy;
      if (!this.isAlt) {
        for (let r = this.rows - 1; r > maxRow; r--) {
          if (this.grid[r].some((c) => c.ch !== ' ' || c.a.bg || c.a.inv)) {
            maxRow = r;
            break;
          }
        }
      }

      let html = '';
      for (let r = 0; r <= maxRow; r++) {
        const curCol = (this.cursorVisible && r === this.cy) ? this.cx : -1;
        html += '<div class="vt-line">' + rowToHtml(this.grid[r], curCol) + '</div>';
      }
      this.screenEl.innerHTML = html;

      if (this._pinnedBottom && this.viewportEl) {
        this.viewportEl.scrollTop = this.viewportEl.scrollHeight;
      }
    }

    getPlainText() {
      const lines = [];
      for (let r = 0; r < this.rows; r++) {
        lines.push(this.grid[r].map((c) => c.ch).join('').replace(/\s+$/, ''));
      }
      return lines.join('\n').trimEnd();
    }
  }

  global.VT100Terminal = VT100Terminal;
})(window);
