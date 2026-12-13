// Five compact tiles plus four gaps fit one row; below that use three then two.
export const OVERVIEW_TILE_MIN_PX = 154; // Existing compact Overview tile width floor.
export const OVERVIEW_TILE_GAP_PX = 10; // Existing Overview grid spacing.
export const OVERVIEW_TILE_COUNT = 5;
export const OVERVIEW_FULL_ROW_MIN_PX = OVERVIEW_TILE_COUNT * OVERVIEW_TILE_MIN_PX + (OVERVIEW_TILE_COUNT - 1) * OVERVIEW_TILE_GAP_PX;
// Below three compact tiles plus two gaps, use one column for narrow screens.
export const OVERVIEW_COMPACT_COLUMNS = 3;
export const OVERVIEW_COMPACT_ROW_MIN_PX = OVERVIEW_COMPACT_COLUMNS * OVERVIEW_TILE_MIN_PX + (OVERVIEW_COMPACT_COLUMNS - 1) * OVERVIEW_TILE_GAP_PX;

// The console's one modal scrim: 40% black over the page, shared by .intel-modal-backdrop and the operator-token
// dialog's ::backdrop so the two modals dim the page alike.
export const MODAL_SCRIM = "rgba(0,0,0,0.4)";
// The token notice sentence keeps a line of its own below this basis and shares the line with its button above it.
// 320px = the narrowest phone viewport the console supports (an iPhone SE width), so on a phone the sentence wraps
// above the button and on any wider screen they sit side by side.
export const OPERATOR_TOKEN_NOTICE_BASIS_PX = 320;
// The token dialog is sized in characters: 60ch is the conventional upper bound of a comfortable reading line, so
// the dialog's explanation reads as short lines at any font size; on a narrower screen it keeps a --space-4 gutter
// on each side (the 2 is the two sides).
export const OPERATOR_TOKEN_DIALOG_MEASURE_CH = 60;
// 600 = semibold, the weight the console's labels and headings already use (.card h3, .layer-card h4, the top-bar
// buttons), so the token field's label reads as a label beside them.
export const OPERATOR_TOKEN_LABEL_WEIGHT = 600;
