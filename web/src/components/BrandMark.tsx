export function BrandMark({
  className = 'h-6 w-6',
  customLogoUrl,
  alt = 'Brand Logo',
}: {
  className?: string
  customLogoUrl?: string
  alt?: string
}) {
  if (customLogoUrl) {
    return <img src={customLogoUrl} alt={alt} className={`${className} object-contain`} />
  }
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 400" fill="none" className={className} aria-hidden="true">
      <polygon
        fill="currentColor"
        points="164.0,71.5 310.0,71.5 373.5,175.5 344.0,221.5 289.0,128.5 140.5,128.5"
      />
      <polygon fill="#FAC921" points="137.0,145.5 195.5,145.5 300.5,326.5 236.5,326.5 135.0,151.0" />
      <polygon fill="currentColor" points="212.5,145.5 276.0,145.5 381.0,326.5 317.0,326.5" />
      <polygon fill="currentColor" points="112.0,169.5 146.5,222.0 86.0,328.5 19.0,328.5" />
    </svg>
  )
}
