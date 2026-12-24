export function validatePasswordStrength(password) {
  const value = typeof password === 'string' ? password : ''
  const checks = {
    length: value.length >= 8 && value.length <= 128,
    noSpaces: !/\s/.test(value),
    upper: /[A-Z]/.test(value),
    lower: /[a-z]/.test(value),
    digit: /[0-9]/.test(value),
    special: /[^A-Za-z0-9\s]/.test(value),
  }

  const errors = []
  if (!checks.length) errors.push('Use 8 to 128 characters.')
  if (!checks.noSpaces) errors.push('Do not include spaces or whitespace.')
  if (!checks.upper) errors.push('Include at least one uppercase letter.')
  if (!checks.lower) errors.push('Include at least one lowercase letter.')
  if (!checks.digit) errors.push('Include at least one number.')
  if (!checks.special) errors.push('Include at least one special character.')

  return {
    valid: errors.length === 0,
    checks,
    errors,
  }
}

export function extractApiError(err, fallback = 'Request failed. Please try again.') {
  const status = err?.response?.status
  const data = err?.response?.data

  if (status === 503) {
    return (
      (typeof data?.detail === 'string' && data.detail) ||
      'Security service is temporarily unavailable. Access was safely denied; please retry shortly.'
    )
  }
  if (status === 429) {
    return (
      (typeof data?.detail === 'string' && data.detail) ||
      'Too many requests. Please wait a moment before trying again.'
    )
  }
  if (typeof data?.detail === 'string' && data.detail) {
    return data.detail
  }
  if (Array.isArray(data?.errors) && data.errors[0]?.msg) {
    return data.errors[0].msg
  }
  return err?.message || fallback
}
