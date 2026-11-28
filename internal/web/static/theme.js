(function () {
	"use strict";

	var root = document.documentElement;
	var THEME_KEY = "jms2c-theme";
	var MODE_KEY = "jms2c-mode";
	var LEGACY_SKIN_KEY = "jms2c-skin";
	var DEFAULT_THEME = "sakura";
	var DEFAULT_MODE = "auto";
	var THEMES = ["sakura", "cyberpunk", "geek", "anime"];
	var MODES = ["auto", "light", "dark"];
	var LEGACY_SKINS = { sakura: "sakura", cyber: "cyberpunk", pixel: "geek" };
	var THEME_NAMES = {
		sakura: "樱花",
		cyberpunk: "赛博朋克",
		geek: "极客",
		anime: "二次元"
	};
	var MODE_NAMES = {
		auto: "跟随系统",
		light: "浅色",
		dark: "深色"
	};
	var media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

	function each(list, fn) {
		Array.prototype.forEach.call(list, fn);
	}

	function queryAll(selector) {
		return document.querySelectorAll(selector);
	}

	function read(key) {
		try {
			return window.localStorage.getItem(key);
		} catch (err) {
			return null;
		}
	}

	function write(key, value) {
		try {
			window.localStorage.setItem(key, value);
		} catch (err) {
			/* localStorage 不可用时仍可在当前会话内切换。 */
		}
	}

	function remove(key) {
		try {
			window.localStorage.removeItem(key);
		} catch (err) {
			/* 忽略。 */
		}
	}

	function normalize(value, allowed, fallback) {
		return allowed.indexOf(value) >= 0 ? value : fallback;
	}

	function systemMode() {
		return media && media.matches ? "dark" : "light";
	}

	function resolvedMode() {
		return state.mode === "auto" ? systemMode() : state.mode;
	}

	/* 迁移 v0.3.0 的键：jms2c-theme=light/dark 是旧明暗，jms2c-skin 是旧皮肤。 */
	function loadState() {
		var storedTheme = read(THEME_KEY);
		var storedMode = read(MODE_KEY);
		var storedSkin = read(LEGACY_SKIN_KEY);
		var migratedMode = null;
		var migratedTheme = null;

		if (storedTheme === "light" || storedTheme === "dark") {
			migratedMode = storedTheme;
			storedTheme = null;
			remove(THEME_KEY);
		}

		if (storedSkin) {
			migratedTheme = LEGACY_SKINS[storedSkin] || null;
			remove(LEGACY_SKIN_KEY);
		}

		if (migratedMode && MODES.indexOf(storedMode) < 0) {
			storedMode = migratedMode;
			write(MODE_KEY, storedMode);
		}

		if (migratedTheme && THEMES.indexOf(storedTheme) < 0) {
			storedTheme = migratedTheme;
			write(THEME_KEY, storedTheme);
		}

		return {
			theme: normalize(storedTheme, THEMES, DEFAULT_THEME),
			mode: normalize(storedMode, MODES, DEFAULT_MODE)
		};
	}

	var state = loadState();

	/* 在 <body> 解析前写入根属性，避免刷新时明暗闪烁。 */
	root.setAttribute("data-theme", state.theme);
	root.setAttribute("data-mode", resolvedMode());

	function themeName() {
		return THEME_NAMES[state.theme] || state.theme;
	}

	function modeName() {
		return MODE_NAMES[state.mode] || state.mode;
	}

	function renderedModeName() {
		return resolvedMode() === "dark" ? "深色" : "浅色";
	}

	function syncControls() {
		each(queryAll("[data-theme-name]"), function (node) {
			node.textContent = themeName();
		});
		each(queryAll("[data-mode-name]"), function (node) {
			node.textContent = modeName();
		});
		each(queryAll("[data-mode-status]"), function (node) {
			node.textContent = renderedModeName();
		});
		each(queryAll("[data-theme-cycle]"), function (button) {
			button.setAttribute("title", "主题：" + state.theme + "（" + themeName() + "），点击切换");
			button.setAttribute("aria-label", "切换主题，当前" + themeName());
		});
		each(queryAll("[data-mode-cycle]"), function (button) {
			button.setAttribute("title", "明暗：" + modeName() + "，点击切换");
			button.setAttribute("aria-label", "切换明暗，当前" + modeName());
		});
		each(queryAll("[data-theme-set]"), function (button) {
			button.setAttribute("aria-pressed", button.getAttribute("data-theme-set") === state.theme ? "true" : "false");
		});
		each(queryAll("[data-mode-set]"), function (button) {
			button.setAttribute("aria-pressed", button.getAttribute("data-mode-set") === state.mode ? "true" : "false");
		});
	}

	function applyTheme(theme, persist) {
		state.theme = normalize(theme, THEMES, state.theme);
		root.setAttribute("data-theme", state.theme);
		syncControls();
		if (persist) {
			write(THEME_KEY, state.theme);
		}
	}

	function applyMode(mode, persist) {
		state.mode = normalize(mode, MODES, state.mode);
		root.setAttribute("data-mode", resolvedMode());
		syncControls();
		if (persist) {
			write(MODE_KEY, state.mode);
		}
	}

	function nextValue(list, current) {
		var index = list.indexOf(current);
		if (index < 0) {
			index = 0;
		}
		return list[(index + 1) % list.length];
	}

	function init() {
		each(queryAll("[data-theme-cycle]"), function (button) {
			button.addEventListener("click", function () {
				applyTheme(nextValue(THEMES, state.theme), true);
			});
		});

		each(queryAll("[data-mode-cycle]"), function (button) {
			button.addEventListener("click", function () {
				applyMode(nextValue(MODES, state.mode), true);
			});
		});

		each(queryAll("[data-theme-set]"), function (button) {
			button.addEventListener("click", function () {
				applyTheme(button.getAttribute("data-theme-set"), true);
			});
		});

		each(queryAll("[data-mode-set]"), function (button) {
			button.addEventListener("click", function () {
				applyMode(button.getAttribute("data-mode-set"), true);
			});
		});

		each(queryAll("[data-theme-reset]"), function (button) {
			button.addEventListener("click", function (event) {
				event.preventDefault();
				remove(THEME_KEY);
				remove(MODE_KEY);
				state.theme = DEFAULT_THEME;
				state.mode = DEFAULT_MODE;
				root.setAttribute("data-theme", DEFAULT_THEME);
				root.setAttribute("data-mode", systemMode());
				syncControls();
			});
		});

		syncControls();
	}

	if (media) {
		var onSystemModeChange = function () {
			if (state.mode === "auto") {
				applyMode("auto", false);
			}
		};
		if (media.addEventListener) {
			media.addEventListener("change", onSystemModeChange);
		} else if (media.addListener) {
			media.addListener(onSystemModeChange);
		}
	}

	if (document.readyState === "loading") {
		document.addEventListener("DOMContentLoaded", init);
	} else {
		init();
	}
})();
