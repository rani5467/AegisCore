export {};

declare global {
  interface Window {
    _cyberai_set_approval?: ((data: any) => void) | undefined;
  }
}
