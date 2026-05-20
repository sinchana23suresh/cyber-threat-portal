document.addEventListener('DOMContentLoaded', () => {
    // 1. Auto-dismiss flash messages after 4 seconds
    const flashMessages = document.querySelectorAll('.flash-message');
    flashMessages.forEach(msg => {
        setTimeout(() => {
            msg.style.transition = 'opacity 0.5s ease-out, transform 0.5s ease-out';
            msg.style.opacity = '0';
            msg.style.transform = 'translateY(-10px)';
            setTimeout(() => msg.remove(), 500);
        }, 4000);
    });

    // Close button for flash messages
    const closeButtons = document.querySelectorAll('.flash-close');
    closeButtons.forEach(btn => {
        btn.addEventListener('click', (e) => {
            const msg = e.target.closest('.flash-message');
            if (msg) msg.remove();
        });
    });

    // 2. Confirm dialog before taking irreversible actions
    const confirmActions = document.querySelectorAll('.confirm-action');
    confirmActions.forEach(btn => {
        btn.addEventListener('click', (e) => {
            const confirmMsg = btn.getAttribute('data-confirm-message') || 'Are you sure you want to perform this action?';
            if (!confirm(confirmMsg)) {
                e.preventDefault();
            }
        });
    });

    // 3. File upload preview
    const fileInput = document.querySelector('.file-upload-input');
    if (fileInput) {
        fileInput.addEventListener('change', (e) => {
            const fileName = e.target.files[0] ? e.target.files[0].name : '';
            const preview = document.querySelector('.file-upload-preview');
            if (preview) {
                if (fileName) {
                    preview.textContent = `Selected: ${fileName}`;
                } else {
                    preview.textContent = '';
                }
            }
        });
    }

    // 4. Mark notification as read via fetch() AJAX call
    const markReadButtons = document.querySelectorAll('.mark-read-btn');
    markReadButtons.forEach(btn => {
        btn.addEventListener('click', async (e) => {
            e.preventDefault();
            const notifId = btn.getAttribute('data-notif-id');
            const notifItem = document.getElementById(`notif-${notifId}`);
            
            try {
                const csrfToken = document.querySelector('meta[name="csrf-token"]')?.getAttribute('content');
                const response = await fetch(`/user/notifications/read/${notifId}`, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-Token': csrfToken
                    }
                });
                
                if (response.ok) {
                    const data = await response.json();
                    if (data.success) {
                        // Mark as read in UI
                        if (notifItem) {
                            notifItem.classList.add('read');
                        }
                        btn.remove(); // Remove the button
                        
                        // Update unread notification count badge in navbar
                        const badges = document.querySelectorAll('.notif-badge');
                        badges.forEach(badge => {
                            let count = parseInt(badge.textContent);
                            if (!isNaN(count) && count > 0) {
                                count = count - 1;
                                if (count === 0) {
                                    badge.remove();
                                } else {
                                    badge.textContent = count;
                                }
                            }
                        });
                    }
                } else {
                    console.error('Failed to mark notification as read');
                }
            } catch (error) {
                console.error('Error during fetch:', error);
            }
        });
    });

    // 5. Client-side form validation
    const validatedForms = document.querySelectorAll('.validated-form');
    validatedForms.forEach(form => {
        form.addEventListener('submit', (e) => {
            let isValid = true;
            const requiredFields = form.querySelectorAll('[required]');
            
            // Remove previous error messages
            form.querySelectorAll('.error-feedback').forEach(el => el.remove());
            
            requiredFields.forEach(field => {
                if (!field.value.trim()) {
                    isValid = false;
                    showFieldError(field, 'This field is required');
                }
            });

            const urlField = form.querySelector('input[type="url"]');
            if (urlField && urlField.value.trim()) {
                const urlPattern = /^(https?:\/\/)?([\da-z\.-]+)\.([a-z\.]{2,6})([\/\w \.-]*)*\/?$/i;
                if (!urlPattern.test(urlField.value.trim())) {
                    isValid = false;
                    showFieldError(urlField, 'Please enter a valid URL');
                }
            }

            if (!isValid) {
                e.preventDefault();
            }
        });
    });

    function showFieldError(field, message) {
        field.style.borderColor = '#ef4444';
        const errorDiv = document.createElement('div');
        errorDiv.className = 'error-feedback';
        errorDiv.style.color = '#ef4444';
        errorDiv.style.fontSize = '0.8rem';
        errorDiv.style.marginTop = '0.25rem';
        errorDiv.textContent = message;
        field.parentNode.appendChild(errorDiv);
        
        field.addEventListener('input', function clearError() {
            field.style.borderColor = '';
            errorDiv.remove();
            field.removeEventListener('input', clearError);
        });
    }

    // 6. Real-time table filter/search (on keyup)
    const searchInput = document.getElementById('table-search');
    if (searchInput) {
        searchInput.addEventListener('keyup', () => {
            const filter = searchInput.value.toLowerCase();
            const rows = document.querySelectorAll('.filterable-table tbody tr');
            
            rows.forEach(row => {
                const text = row.textContent.toLowerCase();
                if (text.includes(filter)) {
                    row.style.display = '';
                } else {
                    row.style.display = 'none';
                }
            });
        });
    }

    // Dropdown filters for reports table
    const statusFilter = document.getElementById('filter-status');
    const severityFilter = document.getElementById('filter-severity');
    const typeFilter = document.getElementById('filter-type');

    if (statusFilter || severityFilter || typeFilter) {
        const applyFilters = () => {
            const rows = document.querySelectorAll('.filterable-table tbody tr');
            
            const statusVal = statusFilter ? statusFilter.value.toLowerCase() : '';
            const severityVal = severityFilter ? severityFilter.value.toLowerCase() : '';
            const typeVal = typeFilter ? typeFilter.value.toLowerCase() : '';

            rows.forEach(row => {
                const rowStatus = row.getAttribute('data-status') ? row.getAttribute('data-status').toLowerCase() : '';
                const rowSeverity = row.getAttribute('data-severity') ? row.getAttribute('data-severity').toLowerCase() : '';
                const rowType = row.getAttribute('data-type') ? row.getAttribute('data-type').toLowerCase() : '';

                let show = true;
                if (statusVal && rowStatus !== statusVal) show = false;
                if (severityVal && rowSeverity !== severityVal) show = false;
                if (typeVal && rowType !== typeVal) show = false;

                row.style.display = show ? '' : 'none';
            });
        };

        if (statusFilter) statusFilter.addEventListener('change', applyFilters);
        if (severityFilter) severityFilter.addEventListener('change', applyFilters);
        if (typeFilter) typeFilter.addEventListener('change', applyFilters);
    }
});

// 7. Chart.js Wrapper Functions for easy initialization
window.CyberPortal = {
    createBarChart: (canvasId, label, labels, dataPoints) => {
        const ctx = document.getElementById(canvasId).getContext('2d');
        return new Chart(ctx, {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    label: label,
                    data: dataPoints,
                    backgroundColor: 'rgba(0, 212, 255, 0.4)',
                    borderColor: '#00d4ff',
                    borderWidth: 2,
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: { color: '#94a3b8', font: { family: 'Orbitron' } }
                    }
                },
                scales: {
                    x: {
                        grid: { color: 'rgba(31, 41, 55, 0.5)' },
                        ticks: { color: '#94a3b8', font: { family: 'Inter' } }
                    },
                    y: {
                        grid: { color: 'rgba(31, 41, 55, 0.5)' },
                        ticks: { color: '#94a3b8', font: { family: 'Inter' }, precision: 0 },
                        beginAtZero: true
                    }
                }
            }
        });
    },

    createLineChart: (canvasId, label, labels, dataPoints) => {
        const ctx = document.getElementById(canvasId).getContext('2d');
        return new Chart(ctx, {
            type: 'line',
            data: {
                labels: labels,
                datasets: [{
                    label: label,
                    data: dataPoints,
                    borderColor: '#7c3aed',
                    backgroundColor: 'rgba(124, 58, 237, 0.1)',
                    fill: true,
                    tension: 0.3,
                    borderWidth: 3,
                    pointBackgroundColor: '#00d4ff',
                    pointBorderColor: '#0a0e1a',
                    pointBorderWidth: 2,
                    pointRadius: 5
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: { color: '#94a3b8', font: { family: 'Orbitron' } }
                    }
                },
                scales: {
                    x: {
                        grid: { color: 'rgba(31, 41, 55, 0.5)' },
                        ticks: { color: '#94a3b8', font: { family: 'Inter' } }
                    },
                    y: {
                        grid: { color: 'rgba(31, 41, 55, 0.5)' },
                        ticks: { color: '#94a3b8', font: { family: 'Inter' }, precision: 0 },
                        beginAtZero: true
                    }
                }
            }
        });
    },

    createDoughnutChart: (canvasId, labels, dataPoints, colors) => {
        const ctx = document.getElementById(canvasId).getContext('2d');
        
        // Define default colors if not provided
        const bgColors = colors || [
            'rgba(16, 185, 129, 0.4)',  // Low/Resolved
            'rgba(245, 158, 11, 0.4)',  // Medium/Pending
            'rgba(249, 115, 22, 0.4)',  // High/Investigating
            'rgba(239, 68, 68, 0.4)'   // Critical/Rejected
        ];
        const borderColors = colors ? colors.map(c => c.replace('0.4', '1.0')) : [
            '#10b981',
            '#f59e0b',
            '#f97316',
            '#ef4444'
        ];

        return new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: labels,
                datasets: [{
                    data: dataPoints,
                    backgroundColor: bgColors,
                    borderColor: borderColors,
                    borderWidth: 2
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'right',
                        labels: { color: '#94a3b8', font: { family: 'Inter' } }
                    }
                }
            }
        });
    }
};
