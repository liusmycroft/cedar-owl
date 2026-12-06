// Policy Y (Zelkova Fig. 2b): everybody may read everything under cs240/,
// except that students are denied the answers.
// The wildcard allow makes the bucket effectively publicly readable:
// principals other than students/tas can read any object (e.g. Class-Roster.pdf),
// and students/tas can read objects other than Exam.pdf / Answer.pdf.
permit(principal, action == Action::"getObject", resource)
when { resource.key like "cs240/*" };

forbid(principal == User::"students", action == Action::"getObject", resource)
when { resource.key == "cs240/Answer.pdf" };
