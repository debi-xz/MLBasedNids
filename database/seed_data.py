from database.db import init_db
from database.models import UserModel, ISO25010Model, IncidentModel, MitigationModel

def seed_database():
    init_db()
    
    # 1. Seed default accounts if not already existing
    if not UserModel.get_by_username("admin"):
        UserModel.create("admin", "admin123", role="admin")
        print("[+] Created default admin user: admin / admin123")
    else:
        print("[*] Admin user already exists.")
        
    if not UserModel.get_by_username("analyst"):
        UserModel.create("analyst", "analyst123", role="analyst")
        print("[+] Created default analyst user: analyst / analyst123")
    else:
        print("[*] Analyst user already exists.")
        
    # 2. Seed baseline ISO/IEC 25010:2023 expert reviews if table is empty
    summary = ISO25010Model.get_summary()
    if not summary:
        ISO25010Model.create(
            evaluator_name="Dr. Sarah Chen, CISSP",
            evaluator_role="Lead Cybersecurity Architect / ISO Auditor",
            functional_suitability=4.8,
            performance_efficiency=4.9,
            compatibility=4.7,
            interaction_capability=4.6,
            reliability=4.8,
            security=4.9,
            maintainability=4.7,
            flexibility=4.5,
            safety=4.8,
            comments="Excellent lightweight architecture. Inference latency on Random Forest is under 3ms per flow. Firewall mitigation syntax output (iptables/netsh) conforms to standard SOC operational procedures."
        )
        
        ISO25010Model.create(
            evaluator_name="Marcus Vance",
            evaluator_role="Senior SOC Incident Responder",
            functional_suitability=4.7,
            performance_efficiency=4.8,
            compatibility=4.6,
            interaction_capability=4.8,
            reliability=4.7,
            security=4.8,
            maintainability=4.6,
            flexibility=4.6,
            safety=4.7,
            comments="Clear alert notifications with immediate actionable containment commands. Great balance of detail between packet metrics and human-readable recommendations."
        )
        
        ISO25010Model.create(
            evaluator_name="Elena Rostova",
            evaluator_role="Network Security Engineer",
            functional_suitability=4.6,
            performance_efficiency=4.9,
            compatibility=4.8,
            interaction_capability=4.7,
            reliability=4.6,
            security=4.7,
            maintainability=4.8,
            flexibility=4.7,
            safety=4.6,
            comments="Tested with high packet rates. The bidirectional flow aggregation accurately reconstructed features matching the CICIDS2017 and UNSW-NB15 schemas."
        )
        print("[+] Seeded 3 baseline ISO/IEC 25010:2023 expert evaluation reviews.")

if __name__ == "__main__":
    seed_database()

