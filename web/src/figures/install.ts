import { tabs } from "./tabs";

export default function mount(root: HTMLElement) {
  root.classList.add("tabbed");
  tabs(root.querySelector<HTMLElement>('[role="tablist"]')!);
}
