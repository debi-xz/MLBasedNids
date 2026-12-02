let throughputChartInstance = null;
let distributionChartInstance = null;
let severityChartInstance = null;

document.addEventListener('DOMContentLoaded', () => {
  initThroughputChart();
  initDistributionChart();
  initSeverityChart();
});

function initThroughputChart() {
  const ctx = document.getElementById('throughputChart');
  if (!ctx) return;

  const initialLabels = Array(15).fill('').map((_, i) => `${i}s`);
  const initialData = Array(15).fill(0);

  throughputChartInstance = new Chart(ctx, {
    type: 'line',
    data: {
      labels: initialLabels,
      datasets: [
        {
          label: 'Packets / sec (PPS)',
          data: initialData,
          borderColor: '#06b6d4',
          backgroundColor: 'rgba(6, 182, 212, 0.1)',
          fill: true,
          tension: 0.35,
          borderWidth: 2,
          pointRadius: 2,
          pointHoverRadius: 5
        },
        {
          label: 'Throughput (Kbit/s)',
          data: initialData,
          borderColor: '#3b82f6',
          backgroundColor: 'rgba(59, 130, 246, 0.05)',
          fill: true,
          tension: 0.35,
          borderWidth: 1.5,
          pointRadius: 1,
          borderDash: [4, 4]
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 400 },
      scales: {
        x: {
          grid: { color: 'rgba(255, 255, 255, 0.05)' },
          ticks: { color: '#9ca3af', font: { size: 10 } }
        },
        y: {
          beginAtZero: true,
          grid: { color: 'rgba(255, 255, 255, 0.05)' },
          ticks: { color: '#9ca3af', font: { size: 10 } }
        }
      },
      plugins: {
        legend: {
          display: true,
          position: 'top',
          labels: { color: '#e5e7eb', boxWidth: 12, font: { size: 11 } }
        },
        tooltip: {
          backgroundColor: '#111827',
          borderColor: '#374151',
          borderWidth: 1,
          titleColor: '#fff',
          bodyColor: '#9ca3af'
        }
      }
    }
  });
}

function initDistributionChart() {
  const ctx = document.getElementById('distributionChart');
  if (!ctx) return;

  distributionChartInstance = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels: ['Normal', 'DoS / DDoS', 'PortScan', 'Brute Force', 'Web Attack', 'Botnet', 'Uncategorized'],
      datasets: [{
        data: [1, 0, 0, 0, 0, 0, 0],
        backgroundColor: [
          '#10b981', // Normal
          '#ef4444', // DoS / DDoS
          '#3b82f6', // PortScan
          '#f59e0b', // Brute Force
          '#ec4899', // Web Attack
          '#8b5cf6', // Botnet
          '#f97316'  // Uncategorized Malicious Flow
        ],
        borderWidth: 2,
        borderColor: '#111827'
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '70%',
      plugins: {
        legend: {
          position: 'bottom',
          labels: { color: '#9ca3af', font: { size: 10 }, boxWidth: 10 }
        }
      }
    }
  });
}

function initSeverityChart() {
  const ctx = document.getElementById('severityChart');
  if (!ctx) return;

  severityChartInstance = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Info'],
      datasets: [{
        label: 'Flows',
        data: [0, 0, 0, 0],
        backgroundColor: ['#ef4444', '#f59e0b', '#3b82f6', '#10b981'],
        borderRadius: 4,
        barThickness: 18
      }]
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 300 },
      scales: {
        x: {
          beginAtZero: true,
          grid: { color: 'rgba(255, 255, 255, 0.05)' },
          ticks: { color: '#9ca3af', precision: 0, font: { size: 10 } }
        },
        y: {
          grid: { display: false },
          ticks: { color: '#e5e7eb', font: { size: 11 } }
        }
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: '#111827',
          borderColor: '#374151',
          borderWidth: 1
        }
      }
    }
  });
}

window.updateChartsWithData = function(data) {
  // Update Throughput Chart
  if (throughputChartInstance && data.throughput_history) {
    const hist = data.throughput_history;
    if (hist.length > 0) {
      throughputChartInstance.data.labels = hist.map(h => h.timestamp);
      throughputChartInstance.data.datasets[0].data = hist.map(h => h.pps);
      throughputChartInstance.data.datasets[1].data = hist.map(h => h.kbps);
      throughputChartInstance.update();
    }
  }

  // Update Classification Distribution Chart
  if (distributionChartInstance && data.attack_distribution) {
    const dist = data.attack_distribution;
    const values = [
      dist["Normal"] || 0,
      dist["DoS / DDoS"] || 0,
      dist["PortScan"] || 0,
      dist["Brute Force"] || 0,
      dist["Web Attack"] || 0,
      dist["Botnet"] || 0,
      dist["Uncategorized Malicious Flow"] || 0
    ];
    const total = values.reduce((a, b) => a + b, 0);
    distributionChartInstance.data.datasets[0].data = total === 0 ? [1, 0, 0, 0, 0, 0, 0] : values;
    distributionChartInstance.update();
  }

  // Update Severity Distribution Chart (Feature D)
  if (severityChartInstance && data.severity_distribution) {
    const sev = data.severity_distribution;
    severityChartInstance.data.datasets[0].data = [
      sev["Critical"] || 0,
      sev["High"] || 0,
      sev["Medium"] || 0,
      sev["Info"] || 0
    ];
    severityChartInstance.update();
  }
};
