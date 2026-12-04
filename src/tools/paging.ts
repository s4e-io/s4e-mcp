export interface PagingInput {
  total: number;
  page: number;
  perPage: number;
  shown: number;
}

export interface PagingOutput {
  line: string;
  total: number;
  page: number;
  per_page: number;
}

export function buildPaging(input: PagingInput): PagingOutput {
  const total = Math.max(0, Math.trunc(input.total));
  const page = Math.max(1, Math.trunc(input.page));
  const perPage = Math.max(1, Math.trunc(input.perPage));
  const shown = Math.max(0, Math.trunc(input.shown));

  if (shown === 0 && page > 1) {
    return {
      line: `Showing 0 of ${total} (page beyond the last page).`,
      total,
      page,
      per_page: perPage,
    };
  }

  const rangeStart = shown === 0 ? 0 : (page - 1) * perPage + 1;
  const rangeEnd = (page - 1) * perPage + shown;
  const more = rangeEnd < total ? ` Pass page=${page + 1} for more.` : "";

  return {
    line: `Showing ${rangeStart}-${rangeEnd} of ${total}.${more}`,
    total,
    page,
    per_page: perPage,
  };
}
