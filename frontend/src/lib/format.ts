/** Format an ISO timestamp as "YYYY-MM-DD HH:MM:SS UTC" (unambiguous for analysts). */
export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '-'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return `${date.toISOString().slice(0, 19).replace('T', ' ')} UTC`
}

/** First 8 characters of a UUID, for compact display. */
export function shortId(id: string): string {
  return id.slice(0, 8)
}
