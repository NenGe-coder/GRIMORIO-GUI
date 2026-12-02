import { mountNetconfigApp } from './ui/app-controller.js';

async function bootstrapApp() {
    const root = document.getElementById('app');
    if (!root) {
        return;
    }
    await mountNetconfigApp(root, {
        capabilityUrls: [
            './data/capabilities/cisco-ios-15.json',
            './data/capabilities/mikrotik-ros-7.json'
        ]
    });
}

bootstrapApp();
