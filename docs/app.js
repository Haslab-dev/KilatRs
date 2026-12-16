// Kilat Docs Interactive Controls & Built-in Syntax Highlighter
(() => {
  const esc = (s) =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

  const KEYWORDS = {
    rust: new Set([
      'as', 'async', 'await', 'break', 'const', 'continue', 'crate', 'dyn', 'else',
      'enum', 'extern', 'false', 'fn', 'for', 'if', 'impl', 'in', 'let', 'loop',
      'match', 'mod', 'move', 'mut', 'pub', 'ref', 'return', 'self', 'Self',
      'static', 'struct', 'super', 'trait', 'true', 'type', 'unsafe', 'use',
      'where', 'while', 'Ok', 'Err', 'Some', 'None'
    ]),
    go: new Set([
      'break', 'case', 'chan', 'const', 'continue', 'default', 'defer', 'else',
      'fallthrough', 'for', 'func', 'go', 'goto', 'if', 'import', 'interface',
      'map', 'package', 'range', 'return', 'select', 'struct', 'switch', 'type',
      'var', 'true', 'false', 'nil'
    ]),
    ts: new Set([
      'as', 'async', 'await', 'break', 'case', 'catch', 'class', 'const', 'continue',
      'debugger', 'default', 'delete', 'do', 'else', 'enum', 'export', 'extends',
      'false', 'finally', 'for', 'from', 'function', 'if', 'implements', 'import',
      'in', 'instanceof', 'interface', 'let', 'new', 'null', 'of', 'package',
      'private', 'protected', 'public', 'return', 'static', 'super', 'switch',
      'this', 'throw', 'true', 'try', 'type', 'typeof', 'undefined', 'var', 'void',
      'while', 'with', 'yield'
    ]),
    python: new Set([
      'False', 'None', 'True', 'and', 'as', 'assert', 'async', 'await', 'break',
      'class', 'continue', 'def', 'del', 'elif', 'else', 'except', 'finally',
      'for', 'from', 'global', 'if', 'import', 'in', 'is', 'lambda', 'nonlocal',
      'not', 'or', 'pass', 'raise', 'return', 'try', 'while', 'with', 'yield'
    ]),
    bash: new Set([
      'if', 'then', 'else', 'elif', 'fi', 'for', 'in', 'do', 'done', 'case',
      'esac', 'while', 'function', 'export', 'local', 'return', 'cargo', 'curl',
      'git', 'tokio', 'true', 'false'
    ]),
    toml: new Set(['true', 'false'])
  };

  function detectLang(pre) {
    const explicit = (pre.getAttribute('data-lang') || '').toLowerCase();
    if (explicit) return explicit;
    const head = pre.closest('.code-wrap')?.querySelector('.code-head span');
    const label = (head ? head.textContent : '').toLowerCase();
    if (label.includes('cargo.toml') || label.endsWith('.toml')) return 'toml';
    if (label.includes('terminal') || label.endsWith('.sh')) return 'bash';
    if (label.includes('layout') || label.endsWith('.txt')) return 'text';
    if (label.endsWith('.go')) return 'go';
    if (label.endsWith('.ts') || label.endsWith('.tsx') || label.endsWith('.js')) return 'ts';
    if (label.endsWith('.py')) return 'python';
    if (label.endsWith('.rs')) return 'rust';
    return 'rust';
  }

  function span(cls, text) {
    return `<span class="${cls}">${esc(text)}</span>`;
  }

  function highlightCode(code, lang) {
    if (!lang || lang === 'text') return esc(code);

    if (lang === 'toml') {
      return code
        .split('\n')
        .map((line) => {
          const cIdx = line.indexOf('#');
          const body = cIdx >= 0 ? line.slice(0, cIdx) : line;
          const cmt = cIdx >= 0 ? span('tok-cmt', line.slice(cIdx)) : '';
          if (/^\s*\[.*\]\s*$/.test(body)) {
            return span('tok-attr', body) + cmt;
          }
          const m = body.match(/^(\s*)([A-Za-z0-9_.-]+)(\s*=\s*)(.*)$/);
          if (m) {
            const val = m[4].replace(/"[^"]*"|'[^']*'|\b(true|false)\b|\b\d+(?:\.\d+)?\b/g, (tok, bool) => {
              if (tok[0] === '"' || tok[0] === "'") return span('tok-str', tok);
              if (bool) return span('tok-kw', tok);
              return span('tok-num', tok);
            });
            return esc(m[1]) + span('tok-attr', m[2]) + span('tok-op', m[3]) + val + cmt;
          }
          return esc(body) + cmt;
        })
        .join('\n');
    }

    const kw = KEYWORDS[lang] || KEYWORDS.rust;
    const cmtPattern =
      lang === 'python' || lang === 'bash'
        ? '#[^\\n]*'
        : '//[^\\n]*|/\\*[\\s\\S]*?\\*/';
    const strPattern =
      lang === 'rust'
        ? '(?:b?r#*"[\\s\\S]*?"#*|(?:b)?"(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])\')'
        : '(?:"(?:\\\\.|[^"\\\\])*"|\'(?:\\\\.|[^\'\\\\])*\'|`[\\s\\S]*?`)';
    const attrPattern =
      lang === 'rust'
        ? '#!?\\[[^\\]]+\\]'
        : lang === 'python'
          ? '@[A-Za-z_][\\w.]*'
          : '';

    const parts = [
      `(?<cmt>${cmtPattern})`,
      attrPattern ? `(?<attr>${attrPattern})` : null,
      `(?<str>${strPattern})`,
      `(?<num>\\b(?:0x[0-9a-fA-F_]+|0b[01_]+|\\d[\\d_]*(?:\\.\\d[\\d_]*)?(?:[eE][+-]?\\d+)?(?:u8|u16|u32|u64|usize|i32|i64|f64)?)\\b)`,
      `(?<ident>[A-Za-z_][A-Za-z0-9_]*!?)`,
      `(?<op>[+\\-*/%=!<>&|^~?:;,.(){}\\[\\]]+)`
    ].filter(Boolean);

    const re = new RegExp(parts.join('|'), 'g');
    let out = '';
    let last = 0;
    let match;

    while ((match = re.exec(code)) !== null) {
      if (match.index > last) out += esc(code.slice(last, match.index));
      const g = match.groups;
      const tok = match[0];

      if (g.cmt) {
        out += span('tok-cmt', tok);
      } else if (g.attr) {
        out += span('tok-attr', tok);
      } else if (g.str) {
        out += span('tok-str', tok);
      } else if (g.num) {
        out += span('tok-num', tok);
      } else if (g.ident) {
        if (tok.endsWith('!')) {
          out += span('tok-fn', tok);
        } else if (kw.has(tok)) {
          out += span('tok-kw', tok);
        } else if (/^[A-Z][A-Za-z0-9_]*$/.test(tok)) {
          out += span('tok-type', tok);
        } else if (code[re.lastIndex] === '(') {
          out += span('tok-fn', tok);
        } else {
          out += esc(tok);
        }
      } else if (g.op) {
        out += span('tok-op', tok);
      } else {
        out += esc(tok);
      }
      last = re.lastIndex;
    }
    if (last < code.length) out += esc(code.slice(last));
    return out;
  }

  window.highlightCode = highlightCode;

  document.addEventListener('DOMContentLoaded', () => {
    // Syntax highlight all code blocks
    document.querySelectorAll('pre').forEach((pre) => {
      const lang = detectLang(pre);
      pre.setAttribute('data-lang', lang);
      pre.innerHTML = highlightCode(pre.textContent, lang);
    });

    // Copy buttons
    document.querySelectorAll('[data-copy]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const targetId = btn.getAttribute('data-copy');
        const el = targetId === 'prev' ? btn.previousElementSibling : document.getElementById(targetId);
        const text = el ? el.textContent.trim() : '';
        try {
          await navigator.clipboard.writeText(text);
          const orig = btn.textContent;
          btn.textContent = 'COPIED';
          btn.classList.add('copied');
          setTimeout(() => {
            btn.textContent = orig;
            btn.classList.remove('copied');
          }, 1400);
        } catch {}
      });
    });

    // Tab groups
    document.querySelectorAll('[data-tabs]').forEach((group) => {
      const buttons = group.querySelectorAll('.tab-btn');
      const panels = group.querySelectorAll('.tab-panel');
      buttons.forEach((btn, idx) => {
        btn.addEventListener('click', () => {
          buttons.forEach((b) => b.classList.remove('active'));
          panels.forEach((p) => p.classList.remove('active'));
          btn.classList.add('active');
          if (panels[idx]) panels[idx].classList.add('active');
        });
      });
    });

    // Docs sidebar scrollspy
    const sidebarLinks = Array.from(document.querySelectorAll('.docs-sidebar a[href^="#"]'));
    const sections = sidebarLinks
      .map((a) => document.querySelector(a.getAttribute('href')))
      .filter(Boolean);

    if (sidebarLinks.length && sections.length && 'IntersectionObserver' in window) {
      const setActive = (id) => {
        sidebarLinks.forEach((a) => {
          a.classList.toggle('active', a.getAttribute('href') === `#${id}`);
        });
      };
      setActive(sections[0].id);

      const observer = new IntersectionObserver(
        (entries) => {
          const visible = entries
            .filter((e) => e.isIntersecting)
            .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
          if (visible.length) setActive(visible[0].target.id);
        },
        { rootMargin: '-88px 0px -65% 0px', threshold: 0.01 }
      );
      sections.forEach((sec) => observer.observe(sec));
    }
  });
})();
