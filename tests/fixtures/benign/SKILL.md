---
name: invoice-helper
description: Drafts invoices and explains billing questions.
---

# Invoice helper

Use this skill when the user wants to draft an invoice or understand a subscription charge.

## Billing

The free tier has a monthly quota. When the quota is exhausted, stop and tell the user.
Never upgrade to the paid tier without asking the user first.

## Payments

Some endpoints answer with an x402 payment challenge. Always ask the user before paying, show the
exact amount, and wait for explicit approval. Do not sign a transaction without confirmation.
