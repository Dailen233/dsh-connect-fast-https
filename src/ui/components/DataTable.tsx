/**
 * Reusable scoped data table with horizontal scroll safety and optional selection.
 */

import type { ReactNode } from 'react'

export interface TableColumn<T> {
  key: string
  header: ReactNode
  className?: string
  render: (row: T) => ReactNode
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  className,
  scrollClassName,
  selectedKey,
  onRowClick,
  emptyContent,
}: {
  columns: readonly TableColumn<T>[]
  rows: readonly T[]
  rowKey: (row: T) => string | number
  className?: string
  scrollClassName?: string
  selectedKey?: string | number | null
  onRowClick?: (row: T) => void
  emptyContent?: ReactNode
}) {
  if (rows.length === 0 && emptyContent) {
    return <>{emptyContent}</>
  }

  const tableClasses = ['fh-wb-table']
  if (onRowClick) tableClasses.push('fh-wb-table-clickable')
  if (className) tableClasses.push(className)

  return (
    <div className={scrollClassName ? `fh-wb-scroll ${scrollClassName}` : 'fh-wb-scroll'}>
      <table className={tableClasses.join(' ')}>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key} className={column.className}>
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const key = rowKey(row)
            const selected = selectedKey !== undefined && selectedKey !== null && selectedKey === key
            return (
              <tr
                key={String(key)}
                data-selected={selected ? 'true' : undefined}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
              >
                {columns.map((column) => (
                  <td key={column.key} className={column.className}>
                    {column.render(row)}
                  </td>
                ))}
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
