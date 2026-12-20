import { describe, it, expect } from 'vitest'
import DOMPurify from 'dompurify'
import { sanitizeRichHTML } from '@/utils/sanitizeRichHTML'

// PR-Foundry/framework#462: lms pinned dompurify 3.2.6, whose SAFE_FOR_XML check (on by default)
// missed the rawtext elements. An attribute could then carry a closing rawtext tag, and markup
// that re-parses the sanitized output (markdownParser.js sets innerHTML from it) breaks out of
// the attribute. Fixed in 3.2.7 (textarea, GHSA-v8jm-5vwx-cfxm) and 3.3.2 (noscript, xmp,
// noembed, noframes, iframe, GHSA-v2wj-7wpq-c8vv).
const RAWTEXT = ['textarea', 'noscript', 'xmp', 'noembed', 'noframes', 'iframe']

describe('dompurify rawtext advisories (GHSA-v8jm-5vwx-cfxm, GHSA-v2wj-7wpq-c8vv)', () => {
	it('ships a dompurify release with both fixes', () => {
		const [major, minor, patch] = DOMPurify.version.split('.').map(Number)
		expect(major * 10000 + minor * 100 + patch).toBeGreaterThanOrEqual(30302)
	})

	for (const tag of RAWTEXT) {
		it(`drops an attribute that closes <${tag}>`, () => {
			const out = sanitizeRichHTML(`<p title="</${tag}><img src=x onerror=alert(1)>">hi</p>`)
			expect(out).not.toMatch(new RegExp(`</${tag}`, 'i'))
			expect(out).toMatch(/hi/)
		})
	}
})
