(function () {
	"use strict";

	var copyTimers = new WeakMap();
	var copyOriginals = new WeakMap();

	function each(list, fn) {
		Array.prototype.forEach.call(list, fn);
	}

	function queryAll(selector) {
		return document.querySelectorAll(selector);
	}

	/* -----------------------------------------------------------------------
	 * 复制
	 * -------------------------------------------------------------------- */

	function fallbackCopy(text) {
		var area = document.createElement("textarea");
		area.value = text;
		area.setAttribute("readonly", "");
		area.className = "app-copy-helper";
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
		function legacyCopy() {
			return new Promise(function (resolve, reject) {
				try {
					fallbackCopy(text);
					resolve();
				} catch (err) {
					reject(err);
				}
			});
		}
		if (navigator.clipboard && window.isSecureContext && navigator.clipboard.writeText) {
			return navigator.clipboard.writeText(text).catch(legacyCopy);
		}
		return legacyCopy();
	}

	function copyLabel(button) {
		return button.querySelector("[data-copy-label]");
	}

	function setCopyLabel(button, text) {
		var label = copyLabel(button);
		if (label) {
			label.textContent = text;
		} else {
			button.textContent = text;
		}
	}

	function bindCopy(button) {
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
		}).catch(function () {
			setCopyLabel(button, "复制失败");
		}).then(function () {
			var timer = window.setTimeout(function () {
				setCopyLabel(button, original);
				copyTimers.delete(button);
			}, 1500);
			copyTimers.set(button, timer);
		});
	}

	document.addEventListener("click", function (event) {
		var button = event.target.closest("[data-copy]");
		if (!button) {
			return;
		}
		event.preventDefault();
		bindCopy(button);
	});

	/* -----------------------------------------------------------------------
	 * 确认弹窗
	 * -------------------------------------------------------------------- */

	var confirmDialog = document.getElementById("confirm-dialog");
	var confirmTitle = document.getElementById("confirm-dialog-title");
	var confirmDesc = document.getElementById("confirm-dialog-desc");
	var pendingForm = null;
	var pendingSubmitter = null;
	var DEFAULT_CONFIRM_TITLE = "确认操作？";

	function resetConfirm() {
		pendingForm = null;
		pendingSubmitter = null;
		if (confirmTitle) {
			confirmTitle.textContent = DEFAULT_CONFIRM_TITLE;
		}
		if (confirmDesc) {
			confirmDesc.textContent = "";
		}
	}

	function supportsDialog() {
		return Boolean(confirmDialog && typeof confirmDialog.showModal === "function");
	}

	function closeConfirm() {
		if (confirmDialog && confirmDialog.open) {
			confirmDialog.close();
			return;
		}
		resetConfirm();
	}

	/* 用 accept 标记放行二次 submit 事件，保留提交按钮的 name/value。 */
	function submitConfirmed(form, submitter) {
		if (typeof form.requestSubmit === "function") {
			form.setAttribute("data-confirm-accepted", "1");
			form.requestSubmit(submitter && submitter.form === form ? submitter : undefined);
			window.setTimeout(function () {
				form.removeAttribute("data-confirm-accepted");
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
		if (form.getAttribute("data-confirm-accepted") === "1") {
			form.removeAttribute("data-confirm-accepted");
			return;
		}
		event.preventDefault();
		var message = form.getAttribute("data-confirm") || "确定执行此操作？";
		var title = form.getAttribute("data-confirm-title") || DEFAULT_CONFIRM_TITLE;

		if (!supportsDialog()) {
			if (window.confirm(message)) {
				submitConfirmed(form, event.submitter || null);
			}
			return;
		}

		pendingForm = form;
		pendingSubmitter = event.submitter || null;
		confirmTitle.textContent = title;
		confirmDesc.textContent = message;
		confirmDialog.showModal();
	}, true);

	if (confirmDialog) {
		confirmDialog.addEventListener("click", function (event) {
			if (event.target !== confirmDialog) {
				return;
			}
			var rect = confirmDialog.getBoundingClientRect();
			var outside = event.clientX < rect.left || event.clientX > rect.right ||
				event.clientY < rect.top || event.clientY > rect.bottom;
			if (outside) {
				confirmDialog.close();
			}
		});
		confirmDialog.addEventListener("close", resetConfirm);
	}

	document.addEventListener("click", function (event) {
		if (event.target.closest("[data-confirm-cancel]")) {
			event.preventDefault();
			closeConfirm();
			return;
		}
		var accept = event.target.closest("[data-confirm-accept]");
		if (!accept || !pendingForm) {
			return;
		}
		event.preventDefault();
		var form = pendingForm;
		var submitter = pendingSubmitter;
		pendingForm = null;
		pendingSubmitter = null;
		if (confirmDialog && confirmDialog.open) {
			confirmDialog.close();
		}
		/* 确认只提交一次；requestSubmit 保留提交按钮的 name/value。 */
		submitConfirmed(form, submitter);
	});

	/* -----------------------------------------------------------------------
	 * 表格横向滚动提示
	 * -------------------------------------------------------------------- */

	function updateTableHints() {
		each(queryAll(".app-table-wrap"), function (wrap) {
			var hint = wrap.previousElementSibling;
			if (!hint || !hint.classList.contains("app-table-hint")) {
				return;
			}
			hint.classList.toggle("is-visible", wrap.scrollWidth > wrap.clientWidth + 1);
		});
	}

	function scheduleTableHints() {
		window.requestAnimationFrame(updateTableHints);
	}

	each(queryAll("details.app-collapse"), function (details) {
		details.addEventListener("toggle", scheduleTableHints);
	});

	scheduleTableHints();
	window.addEventListener("resize", scheduleTableHints);
	window.addEventListener("load", scheduleTableHints);
})();
