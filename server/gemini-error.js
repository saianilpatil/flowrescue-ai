// Return only fixed labels. SDK error messages may contain request details,
// credentials, or imported source and must never be written to application logs.
export function classifyGeminiError(error) {
  if (error?.status !== 400) return "other";
  const message = typeof error.message === "string" ? error.message.slice(0, 8000) : "";
  if (/API_KEY_INVALID|api key (?:is )?(?:invalid|not valid|expired)/i.test(message)) {
    return "api_key_invalid";
  }
  if (/API_KEY_SERVICE_BLOCKED|API_KEY_HTTP_REFERRER_BLOCKED|API_KEY_IP_ADDRESS_BLOCKED|api key.*restrict/i.test(message)) {
    return "api_key_restricted";
  }
  if (/SERVICE_DISABLED|API has not been used|API is disabled/i.test(message)) {
    return "api_disabled";
  }
  if (/models?\/[^\s"']+.*(?:not found|not supported|unavailable)|(?:not found|not supported).*models?\//i.test(message)) {
    return "model_unavailable";
  }
  if (/billing|paid tier|payment/i.test(message)) {
    return "billing_required";
  }
  if (/INVALID_ARGUMENT|Invalid JSON payload|function.calling|functionDeclarations|responseJsonSchema/i.test(message)) {
    return "invalid_request";
  }
  return "unclassified_bad_request";
}
