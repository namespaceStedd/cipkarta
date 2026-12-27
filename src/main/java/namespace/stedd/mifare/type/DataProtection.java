package namespace.stedd.mifare.type;

/**
 * Перечисление режимов защиты передачи данных.
 * @author Namespace Stedd
 */
public class DataProtection {

    /*
     * Операция MAC в команде Шифрование
     * AES
     * MAC в ответе
     * Read Data Да/Нет Да/Нет Да/Нет
     * Write Data Строго Да Да/Нет Да/Нет
     * Increment Строго Да Строго Да Да/Нет
     * Decrement Строго Да Строго Да Да/Нет
     * Transfer Строго Да Строго Нет Да/Нет
     * Increment
     * Transfer
     * Строго Да Строго Да Да/Нет
     * Decrement
     * Transfer
     * Строго Да Строго Да Да/Нет
     * Restore Строго Да Да/Нет* Да/Нет*
     * * Должны быть либо оба Да, либо оба Нет.
     */

    /**
     * Чтение данных.
     */
    public static ReadData readData = new ReadData(true, true, false);

    /**
     * Запись данных.
     */
    public static WriteData writeData = new WriteData(true, false);

    /**
     * Увеличение значения.
     */
    public static Increment increment = new Increment(false);

    /**
     * Уменьшение значения.
     */
    public static Decrement decrement = new Decrement(false);

    /**
     * Передача данных.
     */
    public static Transfer transfer = new Transfer(false);

    /**
     * Увеличение и передача значения.
     */
    public static IncrementTransfer incrementTransfer = new IncrementTransfer(false);

    /**
     * Уменьшение и передача значения.
     */
    public static DecrementTransfer decrementTransfer = new DecrementTransfer(false);

    /**
     * Восстановление данных.
     */
    public static Restore restore = new Restore(true, true);

    /**
     * Чтение данных.
     * @author Namespace Stedd
     */
    public static class ReadData extends Mode {

        /**
         * Создание режима чтения данных.
         * @author Namespace Stedd
         * @param cmdMacIncluding включение MAC в команду
         * @param aesEncrypting шифрование AES
         * @param answerMacIncluding включение MAC в ответ
         */
        protected ReadData(boolean cmdMacIncluding, boolean aesEncrypting, boolean answerMacIncluding) {
            super((byte) 0x00, cmdMacIncluding, aesEncrypting, answerMacIncluding);
        }

        /**
         * Определение включения MAC в команде.
         * @author Namespace Stedd
         * @param cmdMacIncluding включение MAC в команду
         * @return чтение данных
         */
        @Override
        public ReadData includeCmdMac(boolean cmdMacIncluding) {
            return (ReadData) super.includeCmdMac(cmdMacIncluding);
        }

        /**
         * Определение шифрования AES.
         * @author Namespace Stedd
         * @param aesEncrypting шифрование AES
         * @return чтение данных
         */
        @Override
        public ReadData aesEncrypting(boolean aesEncrypting) {
            return (ReadData) super.aesEncrypting(aesEncrypting);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return чтение данных
         */
        @Override
        public ReadData includeAnswerMac(boolean answerMacIncluding) {
            return (ReadData) super.includeAnswerMac(answerMacIncluding);
        }

    }

    /**
     * Запись данных.
     * @author Namespace Stedd
     */
    public static class WriteData extends Mode {

        /**
         * Создание режима записи данных.
         * @author Namespace Stedd
         * @param aesEncrypting шифрование AES
         * @param answerMacIncluding включение MAC в ответ
         */
        public WriteData(boolean aesEncrypting, boolean answerMacIncluding) {
            super((byte) 0x00, true, aesEncrypting, answerMacIncluding);
        }

        /**
         * Определение шифрования AES.
         * @author Namespace Stedd
         * @param aesEncrypting шифрование AES
         * @return запись данных
         */
        @Override
        public WriteData aesEncrypting(boolean aesEncrypting) {
            return (WriteData) super.aesEncrypting(aesEncrypting);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return запись данных
         */
        @Override
        public WriteData includeAnswerMac(boolean answerMacIncluding) {
            return (WriteData) super.includeAnswerMac(answerMacIncluding);
        }

    }

    /**
     * Увеличение значения.
     * @author Namespace Stedd
     */
    public static class Increment extends Mode {

        /**
         * Создание режима увеличения значения.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         */
        public Increment(boolean answerMacIncluding) {
            super((byte) 0xb0, true, true, answerMacIncluding);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return увеличение значения
         */
        @Override
        public Increment includeAnswerMac(boolean answerMacIncluding) {
            return (Increment) super.includeAnswerMac(answerMacIncluding);
        }

    }

    /**
     * Уменьшение значения.
     * @author Namespace Stedd
     */
    public static class Decrement extends Mode {

        /**
         * Создание режима уменьшения значения.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         */
        public Decrement(boolean answerMacIncluding) {
            super((byte) 0xb2, true, true, answerMacIncluding);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return уменьшение значения
         */
        @Override
        public Decrement includeAnswerMac(boolean answerMacIncluding) {
            return (Decrement) super.includeAnswerMac(answerMacIncluding);
        }

    }

    /**
     * Передача данных.
     * @author Namespace Stedd
     */
    public static class Transfer extends Mode {

        /**
         * Создание режима передачи данных.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         */
        public Transfer(boolean answerMacIncluding) {
            super((byte) 0xb4, true, false, answerMacIncluding);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return передача данных
         */
        @Override
        public Transfer includeAnswerMac(boolean answerMacIncluding) {
            return (Transfer) super.includeAnswerMac(answerMacIncluding);
        }

    }

    /**
     * Увеличение и передача значения.
     * @author Namespace Stedd
     */
    public static class IncrementTransfer extends Mode {

        /**
         * Создание режима увеличения и передачи значения.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         */
        public IncrementTransfer(boolean answerMacIncluding) {
            super((byte) 0xb6, true, true, answerMacIncluding);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return увеличение и передача значения
         */
        @Override
        public IncrementTransfer includeAnswerMac(boolean answerMacIncluding) {
            return (IncrementTransfer) super.includeAnswerMac(answerMacIncluding);
        }

    }

    /**
     * Уменьшение и передача значения.
     * @author Namespace Stedd
     */
    public static class DecrementTransfer extends Mode {

        /**
         * Создание режима уменьшения и передачи значения.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         */
        public DecrementTransfer(boolean answerMacIncluding) {
            super((byte) 0xb8, true, true, answerMacIncluding);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return уменьшение и передача значения
         */
        @Override
        public DecrementTransfer includeAnswerMac(boolean answerMacIncluding) {
            return (DecrementTransfer) super.includeAnswerMac(answerMacIncluding);
        }

    }

    /**
     * Восстановление данных.
     * @author Namespace Stedd
     */
    public static class Restore extends Mode {

        /**
         * Создание режима восстановления данных.
         * @author Namespace Stedd
         * @param aesEncrypting шифрование AES
         * @param answerMacIncluding включение MAC в ответ
         */
        public Restore(boolean aesEncrypting, boolean answerMacIncluding) {
            super((byte) 0xc2, true, aesEncrypting && answerMacIncluding, answerMacIncluding && aesEncrypting);
        }

        /**
         * Определение шифрования AES.
         * @author Namespace Stedd
         * @param aesEncrypting шифрование AES
         * @return восстановление данных
         */
        @Override
        public Restore aesEncrypting(boolean aesEncrypting) {
//            this.cmdMacIncluding = true;
            return this.isAesEncrypting() == aesEncrypting && this.isAnswerMacIncluding() == aesEncrypting ?
                    this :
                    (Restore) super.aesEncrypting(aesEncrypting).includeAnswerMac(aesEncrypting);
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return восстановление данных
         */
        @Override
        public Restore includeAnswerMac(boolean answerMacIncluding) {
            return this.isAnswerMacIncluding() == answerMacIncluding && this.isAesEncrypting() == answerMacIncluding ?
                    this :
                    (Restore) super.includeAnswerMac(answerMacIncluding).aesEncrypting(answerMacIncluding);
        }

    }

    /**
     * Вид режима защиты передачи данных.
     * @author Namespace Stedd
     */
    public abstract static class Mode implements Cloneable {

        /**
         * Тип операции.
         */
        private final byte operationType;

        /**
         * Включение MAC в команду.
         */
        private boolean cmdMacIncluding;

        /**
         * Шифрование AES.
         */
        private boolean aesEncrypting;

        /**
         * Включение MAC в ответ.
         */
        private boolean answerMacIncluding;

        /**
         * Создание вида режима защиты передачи данных.
         * @author Namespace Stedd
         * @param operationType тип операции
         * @param cmdMacIncluding включение MAC в команду
         * @param aesEncrypting шифрование AES
         * @param answerMacIncluding включение MAC в ответ
         */
        protected Mode(byte operationType, boolean cmdMacIncluding, boolean aesEncrypting, boolean answerMacIncluding) {
            this.operationType = operationType;
            this.cmdMacIncluding = cmdMacIncluding;
            this.aesEncrypting = aesEncrypting;
            this.answerMacIncluding = answerMacIncluding;
        }

        /**
         * Создание вида режима защиты передачи данных.
         * @author Namespace Stedd
         * @param cmdMacIncluding включение MAC в команду
         * @param aesEncrypting шифрование AES
         * @param answerMacIncluding включение MAC в ответ
         * @return вид режима защиты передачи данных
         */
        protected static Mode of(boolean cmdMacIncluding, boolean aesEncrypting, boolean answerMacIncluding) {
            return new Mode((byte) 0x00, cmdMacIncluding, aesEncrypting, answerMacIncluding) {

            };
        }

        /**
         * Получение типа операции.
         * @author Namespace Stedd
         * @return тип операции
         */
        public byte getOperationType() {
            return this.operationType;
        }

        /**
         * Получение показателя включения MAC в команду.
         * @author Namespace Stedd
         * @return показатель включения MAC в команду
         */
        protected boolean isCmdMacIncluding() {
            return this.cmdMacIncluding;
        }

        /**
         * Определение включения MAC в команде.
         * @author Namespace Stedd
         * @param cmdMacIncluding включение MAC в команду
         * @return вид режима защиты передачи данных
         */
        protected Mode includeCmdMac(boolean cmdMacIncluding) {
            this.cmdMacIncluding = cmdMacIncluding;
            return this;
        }

        /**
         * Получение показателя шифрования AES.
         * @author Namespace Stedd
         * @return показатель шифрования AES
         */
        protected boolean isAesEncrypting() {
            return this.aesEncrypting;
        }

        /**
         * Определение шифрования AES.
         * @author Namespace Stedd
         * @param aesEncrypting шифрование AES
         * @return вид режима защиты передачи данных
         */
        protected Mode aesEncrypting(boolean aesEncrypting) {
            this.aesEncrypting = aesEncrypting;
            return this;
        }

        /**
         * Получение показателя включения MAC в ответ.
         * @author Namespace Stedd
         * @return показатель включения MAC в ответ
         */
        protected boolean isAnswerMacIncluding() {
            return this.answerMacIncluding;
        }

        /**
         * Определение включения MAC в ответ.
         * @author Namespace Stedd
         * @param answerMacIncluding включение MAC в ответ
         * @return вид режима защиты передачи данных
         */
        protected Mode includeAnswerMac(boolean answerMacIncluding) {
            this.answerMacIncluding = answerMacIncluding;
            return this;
        }

        /**
         * Получение значения комбинации режима.
         * @author Namespace Stedd
         * @return значение комбинации режима
         */
        public byte getValue() {
            int cmdMacIncluding = this.cmdMacIncluding ? 0b000 : 0b100;
            int aesEncrypting = this.aesEncrypting ? 0b00 : 0b10;
            int answerMacIncluding = this.answerMacIncluding ? 0b1 : 0b0;
            return (byte) (cmdMacIncluding + aesEncrypting + answerMacIncluding);
            // TODO: WHY?
//            System.out.println(((cmdMacIncluding & 0b1) << 2) + ((aesEncrypting & 0b1) << 1) + answerMacIncluding & 0b1);
//            System.out.println(((cmdMacIncluding << 2) & 0b100) + ((aesEncrypting << 1) & 0b10) + answerMacIncluding & 0b1);
//            return (byte) (((cmdMacIncluding & 0b1) << 2) + ((aesEncrypting & 0b1) << 1) + answerMacIncluding & 0b1);
//            return (byte) (((cmdMacIncluding << 2) & 0b111) + ((aesEncrypting << 1) & 0b11) + answerMacIncluding & 0b1);
        }

        /**
         * Преобразование режима защиты передачи данных в строку.
         * @author Namespace Stedd
         * @return строчный режим защиты передачи данных
         */
        @Override
        public String toString() {
            return String.valueOf(this.getValue());
        }

        /**
         * Клонирование вида режима защиты передачи данных.
         * @author Namespace Stedd
         * @return клонированный вид режима защиты передачи данных
         */
        @Override
        public Mode clone() {
            try {
                return (Mode) super.clone();
            } catch (CloneNotSupportedException ignored) {
//                return new Mode(this.operationType, this.cmdMacIncluding, this.aesEncrypting, this.answerMacIncluding) {
//                };
                return this.copy(this.operationType);
            }
        }

        /**
         * Копирование одного вида режима защиты передачи данных в другой.
         * @author Namespace Stedd
         * @param operationType тип операции
         * @return скопированный вид режима защиты передачи данных
         */
        public Mode copy(byte operationType) {
            return new Mode(operationType, this.cmdMacIncluding, this.aesEncrypting, this.answerMacIncluding) {
            };
        }

    }

}
