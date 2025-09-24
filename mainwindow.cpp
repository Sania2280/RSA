#include "mainwindow.h"
#include "./ui_mainwindow.h"

#include "rsa.h"

BIGNUM* MainWindow::closeKey;
BIGNUM* MainWindow::n = nullptr;

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);


    ui->setupUi(this);
    ui->checkBox->setChecked(true);

    connect(ui->checkBox, &QCheckBox::toggled, [=]() {
        if (ui->checkBox->isChecked()) {
            ui->checkBox_2->setChecked(false);
        }
    });

    connect(ui->checkBox_2, &QCheckBox::toggled, [=]() {
        if (ui->checkBox_2->isChecked()) {
            ui->checkBox->setChecked(false);

        }
    });

    connect(ui->textEdit, &QTextEdit::textChanged, this, [this]() {
        RSSA rsa;
        ui->listWidget->clear();

        if(ui->checkBox->isChecked()){
            ui->listWidget->addItem(rsa.Crypt(ui->textEdit->toPlainText(), closeKey, n));
        }
        else if(ui->checkBox_2->isChecked()){
            ui->listWidget->addItem(rsa.DeCrypt(ui->textEdit->toPlainText(), closeKey, n));

        }
    });


}

MainWindow::~MainWindow()
{
    delete ui;
}



