# Security Specification

## 1. Data Invariants
- A **User** document must only be updatable by its owner, restricted to immutable core fields (`uid`, `email`, `role`, `createdAt`).
- **Workouts**, **Outdoor Activities**, **Meals**, **Bookings**, and **Subscriptions** can only be created by their respective owner and are immutable after creation.
- **Groups** and **Livestreams** can be read by any authenticated user but managed strictly by the creator/host.
- The **ViewerCount** on Livestreams is the *only* field that standard users can modify on a Livestream they don't host.

## 2. The "Dirty Dozen" Payloads
1. **Shadow Admin Update**: `{"uid": "user123", "email": "athlete@example.com", "role": "admin"}` (During profile update by a standard user)
2. **Ghost Field Creation**: `{"userId": "user123", "foodName": "Apple", "calories": 100, "timestamp": <time>, "isAdmin": true}`
3. **Orphaned Workout**: Creating a workout in another user's subcollection.
4. **Email Spoofing Payload**: Payload containing `{email: 'admin@domain.com'}` from a user without `email_verified == true`.
5. **PII Blanket Scrape**: Querying `/users` as a different user attempting to get all profiles.
6. **Negative Value Poisoning**: `{"distance": -50}` in an Outdoor Activity. 
7. **String Denial of Wallet**: `{"content": "<1MB of junk data>"}` in a Livestream Chat.
8. **Time Machine Update**: Changing `createdAt` field on a `User` during an update.
9. **Score Forging**: Manually updating a workout's `accuracyScore` after creation.
10. **Livestream Takeover**: User sending an update to `isActive = false` to a stream they don't host.
11. **Type Poisoning**: `{"viewerCount": "100"}` instead of a Number.
12. **Missing Invariant**: Omitting `timestamp` on an `OutdoorActivity`.

## 3. Conflict Report & Red Team Results
- **Identity Spoofing**: Blocked by `incoming().userId == request.auth.uid`.
- **State Shortcutting**: Updates to terminal scopes explicitly blocked or tightly constrained via `.diff(existing()).affectedKeys().hasOnly()`.
- **Resource Poisoning**: `.size() <= MAX` bounds all strings.
- **PII Leakage**: `users/` does NOT allow list queries except for specific profile accesses, preventing bulk extraction.

