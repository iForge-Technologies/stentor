/**
 * `<LocalSearchPanel>` — Client-side encrypted search drawer (never hits server).
 */
import { IconLock } from "../icons";
import { EmptyState, SearchPill, SideDrawer } from "../primitives";
import { formatTimeShort } from "../format";
import type { UiSearchResult } from "../types";

export interface LocalSearchPanelProps {
  query: string;
  results: UiSearchResult[];
  onQueryChange: (q: string) => void;
  onJumpToMessage: (res: UiSearchResult) => void;
  onClose: () => void;
}

export function LocalSearchPanel({
  query,
  results,
  onQueryChange,
  onJumpToMessage,
  onClose,
}: LocalSearchPanelProps) {
  return (
    <SideDrawer title="Local search" onClose={onClose} ariaLabel="Local encrypted search">
      <SearchPill
        value={query}
        onChange={onQueryChange}
        placeholder="Search messages on this device…"
        ariaLabel="Search encrypted index"
      />
      <p className="sto-search-note">
        <IconLock size={12} />
        <span>Index stays local. Queries are never sent to the server.</span>
      </p>

      {!query.trim() ? (
        <EmptyState
          title="Search your archive"
          description="Find messages, polls, or filenames in your encrypted local index."
        />
      ) : results.length === 0 ? (
        <EmptyState
          title="No matches"
          description={`Nothing found for "${query.trim()}".`}
        />
      ) : (
        <ul className="sto-search-list" aria-label="Search results">
          {results.map((r) => (
            <li key={`${r.conversationId}-${r.messageId}`}>
              <button
                type="button"
                className="sto-search-row"
                onClick={() => onJumpToMessage(r)}
              >
                <div className="sto-search-row-top">
                  <strong>{r.conversationTitle}</strong>
                  <span className="st-tabular">{formatTimeShort(r.sentAtMs)}</span>
                </div>
                <span className="sto-search-sender">@{r.senderHandle.replace(/^@/, "")}</span>
                <span className="sto-search-snippet">{r.snippet}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </SideDrawer>
  );
}
