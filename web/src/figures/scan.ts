import { tabs } from "./tabs";

/** One tab per file in the scanned repository. The inactive files are hidden by CSS from the first paint. */
export default function mount(root: HTMLElement) {
  tabs(root.querySelector<HTMLElement>('[role="tablist"]')!);
}
