# Style

- Write for someone who uses the product and has never seen its code.
- One line for each change, in the past tense: "Fixed the wrong total in the cart when a voucher was removed."
- Start with what changed, not with the reason. Add the reason only when users have to act.
- Put changes that break something first, in bold, with what to do about them.
- Name an issue at the end of the line when the commit names one: "(SHOP-412)". The tracker is at https://tracker.fernleaf.invalid/.
- Leave out names of people.

An entry looks like this:

```markdown
## 3.8.0

### Added
- Search now finds products by their article number (SHOP-398)

### Fixed
- Fixed the wrong total in the cart when a voucher was removed (SHOP-412)
```
