// The constants of the program. Times and lengths without a unit are milliseconds. These are
// values of the source of the program, not runtime settings.

// The format number of the credential log this program reads. The program hands the user key only
// to a node that writes records of this number.
const LOG_FORMAT = 4;
// The period of the delegation a new encryption key starts with, and the period a screen offers on
// a device that keeps none: the longest period.
const FIRST_PERIOD_DAYS = 30;
// The first_gen of a command is an integer of at least 1 and below this number, 2^52.
const FIRST_GEN_BOUND = 4503599627370496;
// How long a device carries the first_gen it made for a key in the commands of that key that can
// make its first setting record (a set command that shows no setting, and an off command): while
// its clock is within 30 days of the time it made the value. A first on, and a first off a node
// without the marking rule records, get the first_gen of their command as their generation, so
// those of the commands that carry one value are of one generation, whenever their records reach
// the log store. Two such commands of a device that still keeps its value get two values only
// where the clock of the device left the 30 days around the time it made that value between
// them. The number stays far below the 365 days after which the setting records of a key are
// removed, so that a value is not given to a first record of the key again once the records
// that carried it are gone.
const FIRST_GEN_LIFE_MS = 2592000000;
// The shortest interval between two renewals of one key in one runtime.
const RENEW_INTERVAL_MS = 600000;
// The shortest interval between two checks of the served program in one runtime.
const PROGRAM_CHECK_INTERVAL_MS = 600000;
// The most sources one check of the served program receives.
const PROGRAM_CANDIDATES = 3;
// How long the judgement of the key of the account stays in the memory of the runtime.
const KEY_JUDGE_TTL_MS = 60000;
// The most pages one read of the setting records of a key reads.
const SETTING_READ_PAGES = 2;
// The records of one page of the access log, and the names one request for record contents
// carries.
const PAGE_ITEMS = 100;
// The pages of the list one reading of older records, or of the first content, asks for at most
// while it has fewer than PAGE_ITEMS records.
const OLDER_PAGES = 12;
// How long before the first setting record of a key the grant events of the nodes before the
// rebuild stop being rows of the access log (compatGrantCut). The clocks of two nodes may differ
// by less than this.
const EARLIER_GRANT_SLACK_MS = 60000;
// The length of the use summary of the access log, in days.
const SUMMARY_DAYS = 7;
// The most further requests the read that fills the use summary sends.
const SUMMARY_REQUESTS = 3;
// How long after a protected screen was shown its confirming actions are not taken.
const SCREEN_ARM_MS = 500;
// The interval at which the state of a master key transfer in progress is read.
const TRANSFER_POLL_MS = 2000;
// The length limits of a text of the operator domain handed to a protected screen.
const DECLARED_TEXT_CHARS = 64;
const DECLARED_CONTEXT_CHARS = 256;
const DECLARED_IDENTITY_CHARS = 254;
// How long a protected screen shows a stored vault value.
const REVEAL_MS = 60000;
// The limits of the reader of DER and CBOR: the depth of a value and the number of its elements.
const DER_MAX_DEPTH = 16;
const DER_MAX_ITEMS = 256;

// ---- Time limits ----

// One request to the backend that names no other limit.
const REQUEST_TIMEOUT_MS = 15000;
// The request for the verification material of the nodes.
const NODES_TIMEOUT_MS = 10000;
// The transport of commands: the backend carries the command to the node, and the node reads the
// setting records and stores one (the store of one record ends within 10 seconds on the node).
const COMMAND_TIMEOUT_MS = 40000;
// The whole of a change of the setting and of a turning off, the wait for the gate included.
const CHANGE_DEADLINE_MS = 45000;
// One page of a list of record names.
const LIST_TIMEOUT_MS = 6000;
// The whole of the first content of the access log.
const FIRST_CONTENT_DEADLINE_MS = 10000;
// The whole of one page of older records.
const OLDER_DEADLINE_MS = 10000;
// The whole of one procedure and of one action of a protected screen, without the time the user
// spends.
const PROCEDURE_DEADLINE_MS = 90000;
