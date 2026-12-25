/**
 * `<SafeMarkdown>` — safe React AST renderer for the Phase 8 markdown subset.
 *
 * Supports: fenced code blocks, blockquotes, unordered/ordered lists, bold,
 * italic, strikethrough, inline monospace code, `@mentions`, and validated
 * `http://`/`https://` links. Never uses `dangerouslySetInnerHTML` and never
 * renders raw HTML.
 */
import { Fragment, memo, useMemo } from "react";
import type { ReactNode } from "react";
import { isSafeHttpUrl } from "./format";

export interface SafeMarkdownProps {
  text: string;
  className?: string;
  onMentionClick?: (handle: string) => void;
}

type InlineToken =
  | { kind: "text"; value: string }
  | { kind: "bold"; children: InlineToken[] }
  | { kind: "italic"; children: InlineToken[] }
  | { kind: "strike"; children: InlineToken[] }
  | { kind: "code"; value: string }
  | { kind: "mention"; handle: string }
  | { kind: "link"; label: string; href: string };

type BlockToken =
  | { kind: "paragraph"; lines: string[] }
  | { kind: "codeblock"; lang: string; code: string }
  | { kind: "blockquote"; lines: string[] }
  | { kind: "ul"; items: string[] }
  | { kind: "ol"; items: string[] };

const INLINE_SOURCE =
  "(`[^`\\n]+`)|(\\[([^\\]]+)\\]\\((https?:\\/\\/[^\\s)]+)\\))|(\\*\\*([^*\\n]+)\\*\\*)|(~~([^~\\n]+)~~)|(\\*([^*\\n]+)\\*)|((?<![\\w])@([a-zA-Z0-9._-]{2,32}))|(https?:\\/\\/[^\\s<>()]+[^\\s<>().,;:!?\"'])";

function tokenizeInline(input: string, depth: number = 0): InlineToken[] {
  if (depth > 3 || input.length === 0) {
    return [{ kind: "text", value: input }];
  }

  // Fresh RegExp per call so recursive inline parsing never resets caller's lastIndex.
  const pattern = new RegExp(INLINE_SOURCE, "g");
  const tokens: InlineToken[] = [];
  let cursor = 0;

  let match: RegExpExecArray | null;
  while ((match = pattern.exec(input)) !== null) {
    if (match[0].length === 0) {
      pattern.lastIndex += 1;
      continue;
    }
    if (match.index > cursor) {
      tokens.push({ kind: "text", value: input.slice(cursor, match.index) });
    }

    if (match[1]) {
      tokens.push({ kind: "code", value: match[1].slice(1, -1) });
    } else if (match[2] && match[3] && match[4] && isSafeHttpUrl(match[4])) {
      tokens.push({ kind: "link", label: match[3], href: match[4] });
    } else if (match[5] && match[6] !== undefined) {
      tokens.push({ kind: "bold", children: tokenizeInline(match[6], depth + 1) });
    } else if (match[7] && match[8] !== undefined) {
      tokens.push({ kind: "strike", children: tokenizeInline(match[8], depth + 1) });
    } else if (match[9] && match[10] !== undefined) {
      tokens.push({ kind: "italic", children: tokenizeInline(match[10], depth + 1) });
    } else if (match[11] && match[12]) {
      tokens.push({ kind: "mention", handle: match[12] });
    } else if (match[13] && isSafeHttpUrl(match[13])) {
      tokens.push({ kind: "link", label: match[13], href: match[13] });
    } else {
      tokens.push({ kind: "text", value: match[0] });
    }

    cursor = match.index + match[0].length;
  }

  if (cursor < input.length) {
    tokens.push({ kind: "text", value: input.slice(cursor) });
  }

  return tokens;
}

function renderInline(
  tokens: InlineToken[],
  keyPrefix: string,
  onMentionClick?: (handle: string) => void,
): ReactNode[] {
  return tokens.map((token, idx) => {
    const key = `${keyPrefix}-${idx}`;
    switch (token.kind) {
      case "text":
        return <Fragment key={key}>{token.value}</Fragment>;
      case "code":
        return (
          <code key={key} className="st-md-code">
            {token.value}
          </code>
        );
      case "bold":
        return (
          <strong key={key} className="st-md-strong">
            {renderInline(token.children, key, onMentionClick)}
          </strong>
        );
      case "italic":
        return <em key={key}>{renderInline(token.children, key, onMentionClick)}</em>;
      case "strike":
        return <del key={key}>{renderInline(token.children, key, onMentionClick)}</del>;
      case "mention":
        if (onMentionClick) {
          return (
            <button
              key={key}
              type="button"
              className="st-md-mention"
              onClick={() => onMentionClick(token.handle)}
            >
              <bdi>@{token.handle}</bdi>
            </button>
          );
        }
        return (
          <span key={key} className="st-md-mention">
            <bdi>@{token.handle}</bdi>
          </span>
        );
      case "link":
        return (
          <a
            key={key}
            href={token.href}
            target="_blank"
            rel="noopener noreferrer"
            className="st-md-link"
          >
            {token.label}
          </a>
        );
    }
  });
}

function parseBlocks(text: string): BlockToken[] {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: BlockToken[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    const fenceMatch = line.match(/^```([a-zA-Z0-9_+-]*)\s*$/);
    if (fenceMatch) {
      const lang = fenceMatch[1] ?? "";
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < lines.length) i += 1; // skip closing fence
      blocks.push({ kind: "codeblock", lang, code: codeLines.join("\n") });
      continue;
    }

    // Blank line
    if (line.trim() === "") {
      i += 1;
      continue;
    }

    // Blockquote
    if (/^>\s?/.test(line)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) {
        quoteLines.push(lines[i].replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push({ kind: "blockquote", lines: quoteLines });
      continue;
    }

    // Unordered list
    if (/^[-*]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^[-*]\s+/, ""));
        i += 1;
      }
      blocks.push({ kind: "ul", items });
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\d+\.\s+/, ""));
        i += 1;
      }
      blocks.push({ kind: "ol", items });
      continue;
    }

    // Paragraph
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !/^```/.test(lines[i]) &&
      !/^>\s?/.test(lines[i]) &&
      !/^[-*]\s+/.test(lines[i]) &&
      !/^\d+\.\s+/.test(lines[i])
    ) {
      paraLines.push(lines[i]);
      i += 1;
    }
    blocks.push({ kind: "paragraph", lines: paraLines });
  }

  return blocks;
}

export const SafeMarkdown = memo(function SafeMarkdown({
  text,
  className,
  onMentionClick,
}: SafeMarkdownProps) {
  const blocks = useMemo(() => parseBlocks(text), [text]);

  return (
    <div className={className ? `st-md ${className}` : "st-md"}>
      {blocks.map((block, bIdx) => {
        const key = `b-${bIdx}`;
        switch (block.kind) {
          case "codeblock":
            return (
              <pre key={key} className="st-md-pre" data-lang={block.lang || undefined}>
                <code>{block.code}</code>
              </pre>
            );
          case "blockquote":
            return (
              <blockquote key={key} className="st-md-quote">
                {block.lines.map((line, lIdx) => (
                  <Fragment key={`${key}-l-${lIdx}`}>
                    {lIdx > 0 && <br />}
                    {renderInline(tokenizeInline(line), `${key}-${lIdx}`, onMentionClick)}
                  </Fragment>
                ))}
              </blockquote>
            );
          case "ul":
            return (
              <ul key={key} className="st-md-list">
                {block.items.map((item, iIdx) => (
                  <li key={`${key}-i-${iIdx}`}>
                    {renderInline(tokenizeInline(item), `${key}-${iIdx}`, onMentionClick)}
                  </li>
                ))}
              </ul>
            );
          case "ol":
            return (
              <ol key={key} className="st-md-list st-md-list--ordered">
                {block.items.map((item, iIdx) => (
                  <li key={`${key}-i-${iIdx}`}>
                    {renderInline(tokenizeInline(item), `${key}-${iIdx}`, onMentionClick)}
                  </li>
                ))}
              </ol>
            );
          case "paragraph":
            return (
              <p key={key} className="st-md-p">
                {block.lines.map((line, lIdx) => (
                  <Fragment key={`${key}-l-${lIdx}`}>
                    {lIdx > 0 && <br />}
                    {renderInline(tokenizeInline(line), `${key}-${lIdx}`, onMentionClick)}
                  </Fragment>
                ))}
              </p>
            );
        }
      })}
    </div>
  );
});
