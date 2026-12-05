import { tabs } from "./tabs";

/** One tab per install method. The inactive methods are hidden by CSS from the first paint. */
export default function mount(root: HTMLElement) {
  tabs(root.querySelector<HTMLElement>('[role="tablist"]')!);
}
