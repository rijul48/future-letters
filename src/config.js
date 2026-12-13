// All product limits live here, so new plans or rules need edits in one place.
// Add a plan (for example "plus") and teach planFor() who is on it.
export const PLANS = {
  free: {
    maxMessageChars: 8000,
    minMessageChars: 20,
    maxSubjectChars: 120,
    maxYearsAhead: 5,
    maxActiveLetters: 5, // waiting letters per account
    maxActiveOtherLetters: 3, // of those, how many may go to other people
  },
  // plus: { maxMessageChars: 30000, maxYearsAhead: 25, maxActiveLetters: 50 },
};

// Hook for later: look the user up in a payments table and return "plus".
export function planFor(env, user) {
  return 'free';
}

export const SETTINGS = {
  deliveryHourLocal: 9, // letters arrive around 9:00 in the writer's own time zone
  codeValidMinutes: 10,
  codeMaxAttempts: 5,
  sessionDays: 30,
  authPerEmailPerHour: 5,
  authPerIpPerHour: 20,
  verifyPerIpPerHour: 30,
  maxYearlyRepeats: 10, // a repeating letter comes back this many more times
  checkinReminderDays: [0, 7, 14, 21], // reminders after a check-in comes due
  checkinReleaseDays: 30, // legacy letters are released this long after the check-in was due
  lettersPerUserPerDay: 20,
  otherRecipientLettersPerUserPerDay: 3, // letters to other people, per writer per day
  maxAttempts: 5, // delivery retries before a letter is marked failed
  claimTimeoutMs: 60 * 60 * 1000, // a stuck "sending" letter is retried after this
  batchSize: 25, // letters handled per hourly run
  maxBodyBytes: 60000, // request size guard
  maxNameChars: 60,
  brand: 'Letters to the Future',
  family: 'a ThoughtsTalk project',
};
