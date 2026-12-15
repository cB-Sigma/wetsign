// The browser package's data types, as this package passes them on. They are written as import types that resolve
// as ESM, so that CommonJS projects can use them too (the browser package is ESM only).

/** An approval waiting for a person, as the server describes it. */
export type ApprovalView = import('wetsign', { with: { 'resolution-mode': 'import' } }).ApprovalView;
/** One way of approving the server offers (a passkey on this computer, a security key, a phone, ...). */
export type ApproverView = import('wetsign', { with: { 'resolution-mode': 'import' } }).ApproverView;
/** The server's answer when a request needs an approval. */
export type Challenge = import('wetsign', { with: { 'resolution-mode': 'import' } }).Challenge;
/** A way of approving the person has set up, as <WetsignEnroll> lists it. */
export type CredentialView = import('wetsign', { with: { 'resolution-mode': 'import' } }).CredentialView;
/** An error answer from the server (application/problem+json). */
export type Problem = import('wetsign', { with: { 'resolution-mode': 'import' } }).Problem;
/** What the person is shown: the action in plain words, and its details. */
export type Summary = import('wetsign', { with: { 'resolution-mode': 'import' } }).Summary;
export type SummaryField = import('wetsign', { with: { 'resolution-mode': 'import' } }).SummaryField;
/** The options the browser package's wetsignFetch takes. */
export type WetsignOptions = import('wetsign', { with: { 'resolution-mode': 'import' } }).WetsignOptions;

/** What the page observed about who is driving it, as sent with a protected request. */
export type Evidence = import('wetsign', { with: { 'resolution-mode': 'import' } }).Evidence;

/** The browser package's exports, for loadWetsign. */
export type BrowserModule = typeof import('wetsign', { with: { 'resolution-mode': 'import' } });
