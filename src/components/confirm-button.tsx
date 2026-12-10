"use client";

import type { ReactNode } from "react";
import { buttonClass } from "./ui";

/** A submit button that asks for confirmation first. */
export function ConfirmButton({ children, message }: { children: ReactNode; message: string }) {
  return (
    <button
      type="submit"
      className={buttonClass("danger")}
      onClick={(e) => {
        if (!confirm(message)) e.preventDefault();
      }}
    >
      {children}
    </button>
  );
}
