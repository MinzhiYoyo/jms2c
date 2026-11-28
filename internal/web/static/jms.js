(function () {
	"use strict";

	/* -----------------------------------------------------------------------
	 * Dialogs
	 *
	 * Theme and mode cycling are intentionally left to theme.js: the Header
	 * uses data-theme-cycle / data-mode-cycle, and binding them here as well
	 * would advance two steps per click.
	 * -------------------------------------------------------------------- */

	function each(list, fn) {
		Array.prototype.forEach.call(list, fn);
	}

	function queryAll(selector) {
		return document.querySelectorAll(selector);
	}

	function openDialog(dialog) {
		if (!dialog || typeof dialog.showModal !== "function" || dialog.open) {
			return false;
		}
		dialog.showModal();
		return true;
	}

	function closeDialog(dialog) {
		if (dialog && typeof dialog.close === "function" && dialog.open) {
			dialog.close();
		}
	}

	document.addEventListener("click", function (event) {
		var opener = event.target.closest("[data-jms-dialog-open]");
		if (opener) {
			var dialog = document.getElementById(opener.getAttribute("data-jms-dialog-open"));
			if (!dialog || typeof dialog.showModal !== "function") {
				return;
			}
			if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
				return;
			}
			event.preventDefault();
			openDialog(dialog);
			return;
		}

		var closer = event.target.closest("[data-jms-dialog-close]");
		if (closer) {
			event.preventDefault();
			closeDialog(closer.closest("dialog"));
		}
	});

	/* Clicking the backdrop (not the dialog box itself) closes the dialog. */
	each(queryAll("dialog.jms-dialog"), function (dialog) {
		dialog.addEventListener("click", function (event) {
			if (event.target !== dialog) {
				return;
			}
			var rect = dialog.getBoundingClientRect();
			var outside = event.clientX < rect.left || event.clientX > rect.right ||
				event.clientY < rect.top || event.clientY > rect.bottom;
			if (outside) {
				dialog.close();
			}
		});
	});

	/* -----------------------------------------------------------------------
	 * Confirm dialog for forms with data-confirm
	 * -------------------------------------------------------------------- */

	var confirmDialog = document.getElementById("jms-confirm");
	var confirmTitle = confirmDialog ? confirmDialog.querySelector("[data-jms-confirm-title]") : null;
	var confirmMessage = confirmDialog ? confirmDialog.querySelector("[data-jms-confirm-message]") : null;
	var pendingForm = null;
	var pendingSubmitter = null;
	var DEFAULT_CONFIRM_TITLE = "确认操作？";

	function resetConfirm() {
		pendingForm = null;
		pendingSubmitter = null;
		if (confirmTitle) {
			confirmTitle.textContent = DEFAULT_CONFIRM_TITLE;
		}
		if (confirmMessage) {
			confirmMessage.textContent = "";
		}
	}

	function submitForm(form, submitter) {
		form.setAttribute("data-jms-confirmed", "1");
		if (typeof form.requestSubmit === "function") {
			form.requestSubmit(submitter && submitter.form === form ? submitter : undefined);
			window.setTimeout(function () {
				form.removeAttribute("data-jms-confirmed");
			}, 0);
			return;
		}
		form.submit();
	}

	document.addEventListener("submit", function (event) {
		var form = event.target.closest("form[data-confirm]");
		if (!form) {
			return;
		}
		if (form.getAttribute("data-jms-confirmed") === "1") {
			form.removeAttribute("data-jms-confirmed");
			return;
		}

		var message = form.getAttribute("data-confirm") || "确定执行此操作？";
		var title = form.getAttribute("data-confirm-title") || DEFAULT_CONFIRM_TITLE;

		if (!confirmDialog || typeof confirmDialog.showModal !== "function") {
			event.preventDefault();
			if (window.confirm(message)) {
				submitForm(form, event.submitter || null);
			}
			return;
		}

		event.preventDefault();
		pendingForm = form;
		pendingSubmitter = event.submitter || null;
		if (confirmTitle) {
			confirmTitle.textContent = title;
		}
		if (confirmMessage) {
			confirmMessage.textContent = message;
		}
		confirmDialog.returnValue = "";
		confirmDialog.showModal();
	}, true);

	if (confirmDialog) {
		confirmDialog.addEventListener("close", function () {
			var form = pendingForm;
			var submitter = pendingSubmitter;
			var accepted = confirmDialog.returnValue === "confirm";
			resetConfirm();
			if (accepted && form) {
				submitForm(form, submitter);
			}
		});
	}

	document.addEventListener("click", function (event) {
		var accept = event.target.closest("[data-jms-confirm-accept]");
		if (!accept) {
			return;
		}
		event.preventDefault();
		if (confirmDialog && typeof confirmDialog.close === "function") {
			confirmDialog.close("confirm");
		}
	});

	/* -----------------------------------------------------------------------
	 * Copy and toast
	 * -------------------------------------------------------------------- */

	var toastNode = document.querySelector("[data-jms-toast]");
	var toastTimer = null;
	var copyTimers = new WeakMap();
	var copyOriginals = new WeakMap();

	function showToast(message) {
		if (!toastNode) {
			return;
		}
		toastNode.textContent = message;
		toastNode.classList.add("is-visible");
		if (toastTimer) {
			window.clearTimeout(toastTimer);
		}
		toastTimer = window.setTimeout(function () {
			toastNode.classList.remove("is-visible");
			toastTimer = null;
		}, 2200);
	}

	function fallbackCopy(text) {
		var area = document.createElement("textarea");
		area.value = text;
		area.setAttribute("readonly", "");
		area.className = "jms-copy-helper";
		document.body.appendChild(area);
		area.select();
		try {
			if (!document.execCommand("copy")) {
				throw new Error("copy command failed");
			}
		} finally {
			document.body.removeChild(area);
		}
	}

	function copyText(text) {
		if (navigator.clipboard && window.isSecureContext && navigator.clipboard.writeText) {
			return navigator.clipboard.writeText(text).catch(function () {
				fallbackCopy(text);
			});
		}
		return new Promise(function (resolve, reject) {
			try {
				fallbackCopy(text);
				resolve();
			} catch (err) {
				reject(err);
			}
		});
	}

	function copyLabel(button) {
		return button.querySelector("[data-copy-label]");
	}

	function setCopyLabel(button, text) {
		var label = copyLabel(button);
		if (label) {
			label.textContent = text;
			return;
		}
		button.textContent = text;
	}

	document.addEventListener("click", function (event) {
		var button = event.target.closest("[data-copy]");
		if (!button) {
			return;
		}
		event.preventDefault();

		var original = copyOriginals.get(button);
		var timer = copyTimers.get(button);
		if (!original) {
			var label = copyLabel(button);
			original = label ? label.textContent : button.textContent;
			copyOriginals.set(button, original);
		}
		if (timer) {
			window.clearTimeout(timer);
		}

		copyText(button.getAttribute("data-copy") || "").then(function () {
			setCopyLabel(button, "已复制");
			showToast("链接已复制");
		}).catch(function () {
			setCopyLabel(button, "复制失败");
			showToast("复制失败，请手动选择链接");
		}).then(function () {
			var next = window.setTimeout(function () {
				setCopyLabel(button, original);
				copyTimers.delete(button);
			}, 1600);
			copyTimers.set(button, next);
		});
	});

	/* -----------------------------------------------------------------------
	 * Schedule cron builder
	 *
	 * The server accepts only the final five-field cron. These controls just
	 * produce that string: interval, hourly, daily, weekly or custom. No
	 * external cron library is used and no second schedule syntax reaches the
	 * backend.
	 * -------------------------------------------------------------------- */

	function scheduleField(root, name) {
		return root.querySelector("[data-jms-" + name + "]");
	}

	function scheduleInt(root, name, fallback, min, max) {
		var field = scheduleField(root, name);
		if (!field) {
			return fallback;
		}
		var value = parseInt(field.value, 10);
		if (isNaN(value)) {
			return fallback;
		}
		if (value < min) {
			return min;
		}
		if (value > max) {
			return max;
		}
		return value;
	}

	function scheduleIntegerPart(value) {
		return /^\d+$/.test(value) ? parseInt(value, 10) : null;
	}

	function initScheduleBuilder(root) {
		var modeSelect = scheduleField(root, "cron-mode");
		var cronInput = scheduleField(root, "cron-input");
		var controls = root.querySelector("[data-jms-cron-controls]");
		if (!modeSelect || !cronInput) {
			return;
		}

		var groups = {};
		each(root.querySelectorAll("[data-jms-cron-group]"), function (group) {
			groups[group.getAttribute("data-jms-cron-group")] = group;
		});

		var generated = cronInput.value.trim();

		function setMode(mode) {
			modeSelect.value = mode;
			cronInput.readOnly = mode !== "custom";
			Object.keys(groups).forEach(function (key) {
				groups[key].hidden = key !== mode;
			});
			if (controls) {
				controls.hidden = mode === "custom";
			}
		}

		function buildCron(mode) {
			if (mode === "interval") {
				var unit = scheduleField(root, "interval-unit");
				var hours = unit && unit.value === "hours";
				var count = scheduleInt(root, "interval-value", 6, 1, hours ? 23 : 59);
				return hours ? "0 */" + count + " * * *" : "*/" + count + " * * * *";
			}
			if (mode === "hourly") {
				return scheduleInt(root, "hourly-minute", 0, 0, 59) + " * * * *";
			}
			if (mode === "daily") {
				return scheduleInt(root, "daily-minute", 0, 0, 59) + " " +
					scheduleInt(root, "daily-hour", 4, 0, 23) + " * * *";
			}
			if (mode === "weekly") {
				var day = scheduleField(root, "weekly-day");
				return scheduleInt(root, "weekly-minute", 0, 0, 59) + " " +
					scheduleInt(root, "weekly-hour", 4, 0, 23) + " * * " +
					(day ? day.value : "1");
			}
			return "";
		}

		function applyGenerated() {
			if (modeSelect.value === "custom") {
				return;
			}
			var value = buildCron(modeSelect.value);
			if (value) {
				cronInput.value = value;
				generated = value;
			}
		}

		function detectMode() {
			var parts = cronInput.value.trim().split(/\s+/);
			if (parts.length !== 5 || parts[2] !== "*" || parts[3] !== "*") {
				return "custom";
			}
			var minute = parts[0];
			var hour = parts[1];
			var weekday = parts[4];

			if (weekday === "*") {
				var minuteStep = /^\*\/(\d+)$/.exec(minute);
				if (minuteStep && hour === "*") {
					var minuteField = scheduleField(root, "interval-value");
					var minuteUnit = scheduleField(root, "interval-unit");
					if (minuteField) {
						minuteField.value = minuteStep[1];
					}
					if (minuteUnit) {
						minuteUnit.value = "minutes";
					}
					return "interval";
				}
				if (minute === "0") {
					var hourStep = /^\*\/(\d+)$/.exec(hour);
					if (hourStep) {
						var hourField = scheduleField(root, "interval-value");
						var hourUnit = scheduleField(root, "interval-unit");
						if (hourField) {
							hourField.value = hourStep[1];
						}
						if (hourUnit) {
							hourUnit.value = "hours";
						}
						return "interval";
					}
				}

				var minutes = scheduleIntegerPart(minute);
				var dailyHour = scheduleIntegerPart(hour);
				if (minutes !== null && hour === "*") {
					var hourlyField = scheduleField(root, "hourly-minute");
					if (hourlyField) {
						hourlyField.value = String(minutes);
					}
					return "hourly";
				}
				if (minutes !== null && dailyHour !== null) {
					var dayMinute = scheduleField(root, "daily-minute");
					var dayHour = scheduleField(root, "daily-hour");
					if (dayMinute) {
						dayMinute.value = String(minutes);
					}
					if (dayHour) {
						dayHour.value = String(dailyHour);
					}
					return "daily";
				}
				return "custom";
			}

			var weeklyDay = scheduleIntegerPart(weekday);
			var weeklyMinute = scheduleIntegerPart(minute);
			var weeklyHour = scheduleIntegerPart(hour);
			if (weeklyDay !== null && weeklyDay >= 0 && weeklyDay <= 6 &&
				weeklyMinute !== null && weeklyHour !== null) {
				var weeklyDayField = scheduleField(root, "weekly-day");
				var weeklyMinuteField = scheduleField(root, "weekly-minute");
				var weeklyHourField = scheduleField(root, "weekly-hour");
				if (weeklyDayField) {
					weeklyDayField.value = String(weeklyDay);
				}
				if (weeklyMinuteField) {
					weeklyMinuteField.value = String(weeklyMinute);
				}
				if (weeklyHourField) {
					weeklyHourField.value = String(weeklyHour);
				}
				return "weekly";
			}
			return "custom";
		}

		modeSelect.addEventListener("change", function () {
			setMode(modeSelect.value);
			applyGenerated();
		});

		each(root.querySelectorAll("[data-jms-cron-controls] input, [data-jms-cron-controls] select"), function (field) {
			field.addEventListener("input", applyGenerated);
			field.addEventListener("change", applyGenerated);
		});

		cronInput.addEventListener("input", function () {
			if (modeSelect.value !== "custom" && cronInput.value.trim() !== generated) {
				setMode("custom");
			}
		});

		var detected = detectMode();
		setMode(detected);
		if (detected !== "custom") {
			applyGenerated();
		}
	}

	each(queryAll("[data-jms-cron-builder]"), initScheduleBuilder);

	/* -----------------------------------------------------------------------
	 * Small form helpers: auto-submit selects and audit page sizing.
	 * -------------------------------------------------------------------- */

	document.addEventListener("change", function (event) {
		var field = event.target.closest("[data-jms-auto-submit]");
		if (!field || !field.form) {
			return;
		}
		if (typeof field.form.requestSubmit === "function") {
			field.form.requestSubmit();
			return;
		}
		field.form.submit();
	});

	// The audit page picks a page size from the visible viewport. It only
	// reloads when the URL has no explicit per value, so a reload can never
	// loop; filters and the current page size stay in the query string.
	function outerHeight(node) {
		if (!node) {
			return 0;
		}
		var style = window.getComputedStyle(node);
		return node.getBoundingClientRect().height +
			(parseFloat(style.marginTop) || 0) +
			(parseFloat(style.marginBottom) || 0);
	}

	function initAuditPaging() {
		var tableCard = document.querySelector("[data-jms-audit-table]");
		if (!tableCard) {
			return;
		}
		var initialParams = new URLSearchParams(window.location.search);
		if (initialParams.has("per")) {
			return;
		}
		if (window.innerWidth <= 760) {
			return;
		}
		var current = parseInt(tableCard.getAttribute("data-jms-audit-per"), 10);
		if (!current) {
			return;
		}
		var body = tableCard.querySelector("tbody");
		if (!body) {
			return;
		}
		var rows = body.querySelectorAll("tr");
		if (rows.length < 2) {
			return;
		}
		var recordHeight = rows[0].getBoundingClientRect().height +
			rows[1].getBoundingClientRect().height;
		if (recordHeight <= 0) {
			return;
		}

		var main = document.querySelector(".jms-main");
		var mainStyle = main ? window.getComputedStyle(main) : null;
		var padding = mainStyle ?
			(parseFloat(mainStyle.paddingTop) || 0) + (parseFloat(mainStyle.paddingBottom) || 0) : 0;
		var tableStyle = window.getComputedStyle(tableCard);
		var used = outerHeight(document.querySelector(".jms-header")) +
			padding +
			outerHeight(document.querySelector(".jms-page-head")) +
			outerHeight(document.querySelector("[data-jms-audit-filters]")) +
			outerHeight(tableCard.querySelector("thead")) +
			(parseFloat(tableStyle.marginTop) || 0) +
			outerHeight(document.querySelector(".jms-pagination-row")) +
			24;
		var available = window.innerHeight - used;
		if (available <= 0) {
			return;
		}
		var per = Math.floor(available / recordHeight);
		per = Math.max(8, Math.min(100, per));
		if (per === current) {
			return;
		}

		var params = new URLSearchParams(window.location.search);
		params.set("per", String(per));
		params.delete("page");
		window.location.replace(window.location.pathname + "?" + params.toString());
	}

	initAuditPaging();

	/* -----------------------------------------------------------------------
	 * Table horizontal scroll hints
	 *
	 * The hint lives immediately before the scroll container and is only
	 * visible while the table is actually wider than its container. Keyboard
	 * users can focus the container itself (tabindex="0" in the template).
	 * -------------------------------------------------------------------- */

	function tableHint(wrap) {
		var hintID = wrap.getAttribute("data-table-scroll-hint");
		var hint = hintID ? document.getElementById(hintID) : null;
		if (!hint) {
			hint = wrap.previousElementSibling;
		}
		return hint && hint.classList.contains("app-table-hint") ? hint : null;
	}

	function updateTableHints() {
		each(queryAll(".jms-table-wrap"), function (wrap) {
			var hint = tableHint(wrap);
			if (!hint) {
				return;
			}
			var overflows = wrap.scrollWidth > wrap.clientWidth + 1;
			hint.classList.toggle("is-visible", overflows);
			if (overflows && hint.id) {
				wrap.setAttribute("aria-describedby", hint.id);
			} else {
				wrap.removeAttribute("aria-describedby");
			}
		});
	}

	function scheduleTableHints() {
		window.requestAnimationFrame(updateTableHints);
	}

	scheduleTableHints();
	window.addEventListener("resize", scheduleTableHints);
	window.addEventListener("load", scheduleTableHints);
})();
