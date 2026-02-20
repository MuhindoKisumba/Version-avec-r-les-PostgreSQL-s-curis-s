/* =====================================================
   1 CREATION DES ROLES
===================================================== */

-- Direction (accès total)
CREATE ROLE direction NOINHERIT;

-- Ressources Humaines
CREATE ROLE rh NOINHERIT;

-- Comptabilité
CREATE ROLE comptabilite NOINHERIT;

-- Employé simple
CREATE ROLE employe_role NOINHERIT;

-- Compte application (connexion)
CREATE ROLE app_user LOGIN PASSWORD 'MotDePasseFort!';


/* =====================================================
   2 ATTRIBUTION DES ROLES
===================================================== */

GRANT direction TO app_user;
GRANT rh TO app_user;
GRANT comptabilite TO app_user;
GRANT employe_role TO app_user;


/* =====================================================
   3 RESTRICTIONS PAR DEFAUT
===================================================== */

REVOKE ALL ON employe FROM PUBLIC;
REVOKE ALL ON audit_employe FROM PUBLIC;


/* =====================================================
   4 DROITS PAR ROLE
===================================================== */

-- Direction : accès total
GRANT SELECT, INSERT, UPDATE, DELETE ON employe TO direction;
GRANT SELECT ON audit_employe TO direction;

-- RH : peut lire et modifier mais PAS supprimer
GRANT SELECT, INSERT, UPDATE ON employe TO rh;
REVOKE DELETE ON employe FROM rh;

-- Comptabilité : accès uniquement aux salaires
GRANT SELECT (id_employe, nom, prenom, salaire_base, devise_salaire)
ON employe TO comptabilite;

-- Employé : lecture restreinte
GRANT SELECT (nom, prenom, fonction, departement, statut)
ON employe TO employe_role;


/* =====================================================
   5 ROW LEVEL SECURITY (RLS)
===================================================== */

ALTER TABLE employe ENABLE ROW LEVEL SECURITY;

-- Politique : un employé ne voit que sa ligne
CREATE POLICY employe_policy
ON employe
FOR SELECT
TO employe_role
USING (current_user = email);


/* =====================================================
   6 PROTECTION AUDIT
===================================================== */

ALTER TABLE audit_employe ENABLE ROW LEVEL SECURITY;

CREATE POLICY audit_direction_only
ON audit_employe
FOR SELECT
TO direction
USING (true);


/* =====================================================
   7 PROTECTION CONTRE MODIFICATION SALAIRE
===================================================== */

CREATE OR REPLACE FUNCTION protection_salaire()
RETURNS TRIGGER AS $$
BEGIN
    IF current_user NOT IN ('direction','comptabilite') THEN
        IF NEW.salaire_base <> OLD.salaire_base THEN
            RAISE EXCEPTION 'Modification du salaire non autorisée';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_protection_salaire
BEFORE UPDATE ON employe
FOR EACH ROW
EXECUTE FUNCTION protection_salaire();


/* =====================================================
   8 INDEX POUR PERFORMANCE
===================================================== */

CREATE INDEX idx_employe_matricule ON employe(matricule);
CREATE INDEX idx_employe_departement ON employe(departement);
CREATE INDEX idx_employe_statut ON employe(statut);
