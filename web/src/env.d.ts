/// <reference types="vite/client" />

declare module 'virtual:panel-search-index' {
  import type { SearchIndexItem } from '@/search'
  export const DEEP_SEARCH_ITEMS: SearchIndexItem[]
}
