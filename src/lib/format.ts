export function formatCount(value: number) {
  return new Intl.NumberFormat("zh-CN").format(value);
}

export function initials(name: string) {
  return name
    .split(" ")
    .map((item) => item[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
}
