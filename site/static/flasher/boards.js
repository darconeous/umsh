/**
 * Board facts for the flasher, read from the data island the Zola template
 * emits from `site/data/hardware.toml`. That file is the single source of
 * truth the hardware page, the manual instructions, and the release manifest
 * all key off, so the ids here match `scripts/firmware_image.py`'s presets and
 * the manifest's board ids exactly.
 */

/** Boards that have firmware to flash, in the order the data file lists them. */
export function loadBoards() {
  const island = document.getElementById("flasher-data");
  if (!island) return [];
  try {
    return JSON.parse(island.textContent).filter((board) => board.flash);
  } catch {
    return [];
  }
}

/** The board named by `?board=<id>`, as the hardware page's buttons link to. */
export function boardFromQuery(boards) {
  const wanted = new URLSearchParams(location.search).get("board");
  return boards.find((board) => board.id === wanted) ?? null;
}

/**
 * The firmware images a board can be flashed with, default first.
 *
 * Nearly every board has exactly one, and its id is the board's own. A board
 * that lists several under `flash.images` is still one board: one entry on
 * the hardware page, one option in the board list, and a choice of image.
 * An image id is what the release manifest and the file names are keyed by.
 */
export function imagesFor(board) {
  if (!board) return [];
  const listed = board.flash?.images;
  return listed?.length ? listed : [{ id: board.id, name: "" }];
}

export function isNrf(board) {
  return board?.flash?.methods?.includes("serial-dfu") ?? false;
}

export function isEsp(board) {
  return board?.flash?.methods?.includes("esp-serial") ?? false;
}

/**
 * How a person puts each board into update mode by hand, written for someone
 * who has never heard the word "bootloader".
 *
 * nRF52840 boards only. The ESP32 boards enter their ROM bootloader from the
 * serial control lines with no help from anyone, so every place this is shown
 * is behind an `isNrf` branch and they need no entry.
 *
 * `hardware.toml`'s `dfu_entry` strings serve the developer docs and mention
 * things like the 1200-baud touch—which is not an instruction a user can
 * follow, it is the trick the Flash button performs for them. These are the
 * human versions, and only of the part a human can do.
 */
const UPDATE_MODE = {
  t1000e:
    "hold its button down and unplug-replug the USB cable twice while still holding it, until the green LED stays solidly lit",
  techo: "quickly press its reset button twice in a row",
  "wio-tracker-l1": "quickly press its reset button twice in a row",
  "sensecap-solar": "quickly press its reset button twice in a row",
  "xiao-nrf52": "quickly press the small reset button on the module twice in a row",
};

export function updateModeFor(board) {
  return UPDATE_MODE[board?.id] ?? "quickly press its reset button twice in a row";
}

/**
 * The bootloader drive's name, for prose. `volume` is a list when the name
 * depends on which bootloader the board runs.
 */
export function volumeFor(board) {
  const volume = board?.flash?.volume;
  return Array.isArray(volume) ? volume.join(" or ") : volume;
}

/**
 * Extra cautions the wizard shows before flashing.
 *
 * These are about the act of flashing from a browser, which is why they live
 * here rather than in `hardware.toml`'s `quirks`—those serve the developer
 * docs and say different things.
 */
const WARNINGS = {
  t1000e: [
    // Flashing only ever writes the application area, so an interrupted
    // update is an inconvenience, not damage—say so, and teach the way out.
    `If an update gets interrupted, nothing is lost—the tracker just sits without working firmware until it gets a complete one. Put it back in update mode by hand (${UPDATE_MODE.t1000e}) and click Flash radio again.`,
  ],
  "sensecap-solar": [
    "When the node is off, any press of the PWR button—however brief—puts it in update mode instead of turning it on. USR is the power button.",
  ],
  "heltec-v3": [
    "If this board previously ran different firmware, flashing clears whatever settings that firmware had stored on it.",
  ],
  "heltec-v3-bridge": [
    "This image has no Bluetooth. Set it up over USB.",
  ],
  "heltec-v4": [
    // The R8 shares the V4's name and shape, but its PSRAM takes over pins
    // this image drives.
    "This firmware is not for the V4-R8, which looks the same but is a different board inside. Check your order: if it says R8 or 8 MB of PSRAM, don't flash this.",
    "Attach the antenna before powering the board: it transmits at up to 29 dBm.",
    "If this board previously ran different firmware, flashing clears whatever settings that firmware had stored on it.",
  ],
  "tbeam-supreme": [
    // The Supreme is sold with three different radios behind one product
    // name, and only the SX1262 has a driver here. A board with the wrong
    // one flashes cleanly and then never reaches the mesh, which is the
    // worst shape a failure can take—so say it before the flash, not after.
    "This firmware is for the SX1262 version. The LR1121 version takes the same image and will run it, but its radio will not work.",
    "If this board previously ran different firmware, flashing clears whatever settings that firmware had stored on it.",
  ],
  "xiao-nrf52": [
    "Only if you flash with a downloaded UF2 file instead of this page: a UF2 built for a different board is silently ignored—the copy looks like it worked, and nothing changes. Flashing from this page rejects a mismatched image with an error.",
  ],
  "xiao-esp32s3": [
    "If this board previously ran different firmware, flashing clears whatever settings that firmware had stored on it.",
  ],
  tdeck: [
    "If this board previously ran different firmware, flashing clears whatever settings that firmware had stored on it.",
  ],
};

/**
 * The cautions for flashing `imageId` onto `board`: the image's own first,
 * then the board's, which hold whichever image goes on it.
 */
export function warningsFor(board, imageId = board?.id) {
  const forBoard = WARNINGS[board?.id] ?? [];
  if (!imageId || imageId === board?.id) return forBoard;
  return [...(WARNINGS[imageId] ?? []), ...forBoard];
}
