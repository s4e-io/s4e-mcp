export type OwnershipVerdict = "owned_by_you" | "owned_by_other" | "available" | "unknown";

export function explainOwnership(message: string | undefined): OwnershipVerdict {
  const text = message || "";
  if (text.includes("already have")) return "owned_by_you";
  if (text.includes("other users")) return "owned_by_other";
  if (text.includes("available for addition")) return "available";
  return "unknown";
}

export function ownershipMessage(verdict: OwnershipVerdict, fallback?: string): string {
  if (verdict === "owned_by_you") return "You already own these assets.";
  if (verdict === "owned_by_other") return "Another account owns these assets.";
  if (verdict === "available") return "These assets can be added.";
  return fallback || "Ownership could not be determined.";
}
