"use client";
// Approve / Reject buttons for one pending approval. They live inside the
// <form action={decideApproval}> on the report page and show feedback while
// the server action is running.
import { useFormStatus } from "react-dom";
import { Button } from "@/components/ui/button";

// Both approval buttons: at least 44px tall, visible keyboard focus ring.
const ACTION_BUTTON_CLASS =
  "h-11 min-w-28 rounded-xl px-5 text-[17px] font-normal transition-colors duration-150 focus-visible:border-transparent focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-card";

export function ApprovalButtons() {
  const { pending, data } = useFormStatus();
  // React includes the clicked (submitter) button's name/value in the form
  // data, so "decision" tells us which button started the submit.
  const clicked = pending ? data?.get("decision") : null;

  return (
    <>
      {/* Approve is the only prominent button; Reject is a quiet grey one. */}
      <Button
        type="submit"
        name="decision"
        value="approved"
        disabled={pending}
        className={`${ACTION_BUTTON_CLASS} font-semibold hover:bg-[color-mix(in_srgb,var(--primary),black_12%)]`}
      >
        {clicked === "approved" ? "Approving..." : "Approve"}
      </Button>
      <Button
        type="submit"
        name="decision"
        value="rejected"
        variant="secondary"
        disabled={pending}
        className={ACTION_BUTTON_CLASS}
      >
        {clicked === "rejected" ? "Rejecting..." : "Reject"}
      </Button>
    </>
  );
}
