// Syntax highlighting for the /api page (interactive response panel and raw JSON mode).
// Loaded from index.html so highlight.js is ready before Blazor renders the page.
(function () {
    function highlight(codeBlock) {
        if (!codeBlock || typeof hljs === 'undefined') return;
        // Reset any previous highlighting before applying it again
        codeBlock.removeAttribute('data-highlighted');
        codeBlock.className = 'language-json';
        const json = codeBlock.textContent;
        codeBlock.replaceChildren(json);
        hljs.highlightElement(codeBlock);
    }

    window.highlightApiResponse = function () {
        highlight(document.querySelector('#json-response'));
    };

    window.highlightJson = function () {
        highlight(document.querySelector('#json-container code'));
    };
})();
