# Security Specification (`security_spec.md`)

## 1. Data Invariants
1. **Identity Integrity**: Every document in `/lost_items/{itemId}` MUST have `ownerId == request.auth.uid` on creation, and `ownerId` is immutable on updates.
2. **Email Verification**: All writes (`create`, `update`) require `request.auth != null` and `request.auth.token.email_verified == true`.
3. **Initial State Enforcement**: Newly created `LostItem` documents MUST start with `status == '보관중'` and MUST NOT contain `returnedAt`.
4. **Terminal State Locking**: Once `status == '반환 완료'`, no further updates are permitted on the document.
5. **Action-Based Update Isolation**: Updates may ONLY transition `status` from `'보관중'` to `'반환 완료'` and set `returnedAt == request.time` and `updatedAt == request.time`, with `affectedKeys().hasOnly(['status', 'returnedAt', 'updatedAt'])`.
6. **Strict Schema & Bounds**: All string fields (`itemName <= 100`, `category <= 50`, `foundLocation <= 120`) and document IDs (`<= 128`, `^[a-zA-Z0-9_\-]+$`) have strict length and pattern bounds. Shadow/unknown keys are rejected via `hasOnly`.
7. **Temporal Integrity**: `createdAt`, `updatedAt`, and `returnedAt` MUST match `request.time`.
8. **Query Enforcement**: `allow list` enforces `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Create**: `{ itemName: "지갑", category: "지갑/잡화", foundLocation: "1층 로비", status: "보관중", ownerId: "anon" }` without auth -> `PERMISSION_DENIED`.
2. **Unverified Email Create**: Same payload with `email_verified: false` -> `PERMISSION_DENIED`.
3. **Identity Spoofing on Create**: Authenticated user `uid_A` attempts to create with `ownerId: "uid_B"` -> `PERMISSION_DENIED`.
4. **Initial Status Bypass**: Creating item directly with `status: "반환 완료"` -> `PERMISSION_DENIED`.
5. **Shadow Field Injection on Create**: Adding `isAdmin: true` or `extraField: "hack"` -> `PERMISSION_DENIED`.
6. **Oversized String DoS**: `itemName` with 101+ characters -> `PERMISSION_DENIED`.
7. **Client-Forged Timestamp**: Setting `createdAt` to a past timestamp instead of `request.time` -> `PERMISSION_DENIED`.
8. **Cross-User Read (`get` / `list`)**: `uid_B` reading or listing `uid_A`'s `/lost_items` -> `PERMISSION_DENIED`.
9. **Illegal Field Mutation on Update**: Changing `itemName` or `ownerId` during update -> `PERMISSION_DENIED`.
10. **Terminal State Reversion**: Updating an item whose `status` is already `'반환 완료'` back to `'보관중'` -> `PERMISSION_DENIED`.
11. **Missing `returnedAt` on Return**: Updating `status` to `'반환 완료'` without setting `returnedAt == request.time` -> `PERMISSION_DENIED`.
12. **Direct Delete Attempt**: Attempting to delete a `/lost_items/{itemId}` record -> `PERMISSION_DENIED`.
