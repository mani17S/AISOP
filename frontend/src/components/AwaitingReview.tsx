/**
 * Cases the signed-in analyst leads whose latest result still needs their decision (never reviewed, or the decision
 * went stale because the run or evidence changed). Read-only list; the decision itself is made on the case screen.
 */
import React, { useEffect, useState } from 'react';
import { api } from '../services/api';
import { AwaitingReviewItem } from '../types';

const SHOWN = 8;

const STATE_TEXT: Record<string, string> = {
  not_reviewed: 'Not reviewed',
  stale: 'Decision out of date',
};

export const AwaitingReview: React.FC<{
  onOpen?: (caseId: string) => void;
  initialItems?: AwaitingReviewItem[];
}> = ({ onOpen, initialItems }) => {
  const [items, setItems] = useState<AwaitingReviewItem[] | null>(initialItems ?? null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (initialItems) return;
    let live = true;
    api.getAwaitingReview()
      .then((r) => { if (live) setItems(r.items); })
      .catch(() => { if (live) setFailed(true); });
    return () => { live = false; };
  }, [initialItems]);

  return (
    <section aria-labelledby="dash-awaiting">
      <h2 className="section-title" id="dash-awaiting">Awaiting your decision</h2>
      {failed ? (
        <p className="status-note">Could not load the review queue</p>
      ) : items === null ? (
        <p className="status-note">Loading</p>
      ) : items.length === 0 ? (
        <p className="status-note">Nothing waits for your decision as case lead</p>
      ) : (
        <ul className="awaiting-list">
          {items.slice(0, SHOWN).map((i) => (
            <li key={i.case_id}>
              <button type="button" className="awaiting-item" onClick={() => onOpen?.(i.case_id)}>
                <span className="awaiting-title">{i.case_number} {i.title}</span>
                <span className="awaiting-meta">{STATE_TEXT[i.review_state] ?? i.review_state}{i.verdict ? ` · evidence ${i.verdict}` : ''}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {items && items.length > SHOWN && <p className="status-note">and {items.length - SHOWN} more, newest shown first</p>}
    </section>
  );
};
