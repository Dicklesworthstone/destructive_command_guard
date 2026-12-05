import { tabs } from "./tabs";

/** Seven tasks, one panel each. The inactive panels are hidden by CSS from the first paint. */
export default function mount(root: HTMLElement) {
  tabs(root.querySelector<HTMLElement>('[role="tablist"]')!);
}
