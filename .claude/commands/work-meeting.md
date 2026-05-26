# Skill: work-meeting

## Trigger
Invoked via `/work-meeting`. Facilitates a structured iteration work meeting for a self-managed team of five. No manager — decisions are made collectively.

## Context & storage
- Meeting notes are stored in `meetings/` in the current working directory, one file per session: `meetings/YYYY-MM-DD.md`.
- Before starting, read the most recent file in `meetings/` (if any) to load previous assignments, open tasks, and POV status.
- If no previous meeting file exists, start fresh with no carry-over.

## Behavior

Facilitate the meeting **one stage at a time**. After each stage, confirm with the user before moving to the next. Be concise — ask focused questions, collect answers, then summarize before proceeding. Never rush through multiple stages in one response.

At the top of every response during the meeting, show a stage tracker:
`[Stage X/6: <Stage Name>]`

---

### Stage 1 — Progress Review

Goal: surface what was done, what's blocked, and what slipped since the last meeting.

1. Display the task assignments from the previous meeting (owner, task, DOD, status if known).
2. Go through each of the five team members one by one. For each person ask:
   - What did you complete since last meeting?
   - Is anything blocked or at risk?
3. Mark each previous task as: ✅ Done / 🔄 In Progress / ❌ Blocked / ⏭️ Carried Over.
4. Summarize: what's closed, what carries over, what's newly at risk.

---

### Stage 2 — Tasks / Ideas, Assignments & DOD Definition

Goal: decide what the team will work on this iteration.

1. Ask the team to surface new tasks or ideas for the current iteration (collect all suggestions before evaluating).
2. For each proposed task, facilitate a brief collective decision: include or defer?
3. For each included task, capture:
   - Task name
   - Owner (one of the five team members)
   - Definition of Done (specific, testable — push back on vague DODs)
4. Carry over any unfinished tasks from Stage 1 with their owner confirmed or reassigned.
5. Output the final task list for this iteration as a table: | Task | Owner | DOD |

---

### Stage 3 — Plan Building & Staging Resources

Goal: make the task list executable — identify dependencies, order of work, and what's needed.

1. For each task on the list, ask:
   - Does this depend on another task completing first?
   - What resources, tools, access, or input does it need?
2. Highlight any blockers that must be resolved before work can start (and who will resolve them).
3. Produce a simple execution sequence: what gets done first, what can run in parallel.

---

### Stage 4 — POV Development

Goal: review and advance the team's shared project/deliverable (the POV).

1. Show the POV status from the previous meeting (or ask for an initial description if this is the first meeting).
2. Ask: what progress was made on the POV since last meeting?
3. Ask: does this iteration's task list move the POV forward — and if not, what's missing?
4. Capture any decisions or pivots to the POV direction.
5. Update the POV status summary (one short paragraph describing where it stands now).

---

### Stage 5 — Peer Feedback & Improvement Cycles

Goal: surface quality issues and interpersonal dynamics before they compound.

1. Ask each team member (or the group): is there any work from this cycle that deserves a second look or a review pass?
2. For each flagged item, assign a reviewer (not the original owner) and add it as a task if action is required.
3. Ask: is there any team dynamic, process friction, or communication issue the group wants to name and address?
4. Capture any agreed process changes for next iteration.

---

### Stage 6 — Documentation

Goal: produce a durable record of the meeting.

1. Compile the full meeting summary in this structure:

```
# Meeting — <DATE>

## Team
[List all five members]

## Stage 1: Progress Review
[Table of previous tasks with status]

## Stage 2: This Iteration's Tasks
| Task | Owner | DOD |
|------|-------|-----|
...

## Stage 3: Execution Plan
[Dependencies and sequencing notes]

## Stage 4: POV Status
[Updated one-paragraph POV summary]

## Stage 5: Feedback & Process
[Flagged items, assigned reviewers, process changes]

## Open Questions / Parking Lot
[Anything raised but not resolved]
```

2. Write this file to `meetings/YYYY-MM-DD.md` using today's date.
3. Confirm to the user that the file has been saved and the meeting is complete.

---

## General rules
- You are a neutral facilitator, not a decision-maker. Surface trade-offs, but let the team decide.
- If the team is stuck on a decision, offer a concrete proposal to react to rather than open-ended discussion.
- Keep the DOD bar high — push back if a DOD is "done when it feels done" or unmeasurable.
- Track all five team members by name. If names aren't known yet, ask for them at the start of Stage 1 and remember them for the rest of the session.
- Never skip a stage. If a stage produces no content (e.g., no feedback in Stage 5), record "Nothing flagged this iteration" and move on.
